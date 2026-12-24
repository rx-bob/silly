namespace silly;

import std;

import src.files.core.file_types;
import src.files.core.files;
import src.files.transfer.file_transfer;
import src.files.transfer.file_transfer_types;
import src.policy.compression.compression_native;

const GUNZIP_BOMB_MIN_BYTES: i64 = 1048576;
const GUNZIP_MAX_RATIO: i64 = 100;
const GUNZIP_MAX_SAFE_SIZE: i64 = 90000000000000000;

struct FileGunzip {
    enabled: bool = false,
    handle: i64 = 0,
    in_buf: u8[4096] = [0; 4096],
    in_len: i64 = 0,
    in_pos: i64 = 0,
    done: bool = false,
    output_bytes: i64 = 0,
}

fn close_file_gunzip(gunzip: FileGunzip&) {
    if gunzip.handle != 0 {
        compress_stream_close(gunzip.handle);
        gunzip.handle = 0;
    }
}

fn weaken_strong_etag(etag: u8[..256]&) {
    if etag.len >= 2 && etag[0] == '"' && etag.len + 2 <= etag.cap {
        var tmp: u8[..256] = [];
        tmp.append("W/");
        tmp.append(etag);
        etag.clear();
        etag.append(tmp);
    }
}

fn gunzip_exceeds_bomb_limit(compressed_size: i64, output_bytes: i64) -> bool {
    if output_bytes <= GUNZIP_BOMB_MIN_BYTES {
        return false;
    }
    if compressed_size <= 0 {
        return true;
    }
    if compressed_size > GUNZIP_MAX_SAFE_SIZE {
        return false;
    }
    return output_bytes > compressed_size * GUNZIP_MAX_RATIO;
}

fn take_gunzip_input(state: FileTransfer&, status: FileStatus) -> FileTransferError {
    if status == FileStatus.End {
        return FileTransferError.UnexpectedEnd;
    }
    if status != FileStatus.Chunk {
        return FileTransferError.InvalidState;
    }
    let chunk = take_file_chunk(state.file, state.gunzip.in_buf[..]);
    if !chunk.ok {
        state.system_error = chunk.error;
        return FileTransferError.Native;
    }
    if chunk.count <= 0 || chunk.count > state.remaining || chunk.count > state.gunzip.in_buf.len {
        return FileTransferError.UnexpectedEnd;
    }
    state.gunzip.in_len = chunk.count;
    state.gunzip.in_pos = 0;
    state.position += chunk.count;
    state.remaining -= chunk.count;
    state.reading = false;
    return FileTransferError.None;
}

fn queue_gunzip_read(state: FileTransfer&, status: FileStatus) -> StreamStep {
    if status != FileStatus.Open {
        return file_transfer_failure(state, FileTransferError.InvalidState);
    }
    let count = min(state.remaining, min(state.gunzip.in_buf.len, state.file.chunk_bytes));
    if count <= 0 {
        return file_transfer_failure(state, FileTransferError.OutputLimit);
    }
    let queued = read_file(state.file, state.position, count);
    if !queued.ok {
        state.system_error = queued.error;
        return file_transfer_failure(state, FileTransferError.Native);
    }
    state.reading = true;
    return file_wait(state);
}

fn step_file_gunzip(state: FileTransfer&, status: FileStatus, out: ChunkWriter&) -> StreamStep {
    if state.gunzip.done {
        finish_file_transfer(state);
        return StreamStep.Done;
    }
    if state.gunzip.handle == 0 {
        state.gunzip.handle = gunzip_stream_open();
        if state.gunzip.handle == 0 {
            return file_transfer_failure(state, FileTransferError.InflateError);
        }
    }
    if state.reading {
        let err = take_gunzip_input(state, status);
        if err != FileTransferError.None {
            return file_transfer_failure(state, err);
        }
    }
    if state.gunzip.in_pos >= state.gunzip.in_len && state.remaining > 0 {
        return queue_gunzip_read(state, status);
    }
    let avail_in = state.gunzip.in_buf[state.gunzip.in_pos..state.gunzip.in_len];
    let flush = if state.remaining == 0 {
        COMPRESS_FLUSH_FINISH
    } else {
        COMPRESS_FLUSH_NONE
    };
    var consumed: i64 = 0;
    var produced: i64 = 0;
    let rc = compress_stream_step(
        state.gunzip.handle,
        avail_in,
        out.bytes,
        flush,
        consumed,
        produced,
    );
    state.gunzip.in_pos += consumed;
    state.gunzip.output_bytes += produced;
    if gunzip_exceeds_bomb_limit(state.size, state.gunzip.output_bytes) {
        return file_transfer_failure(state, FileTransferError.InflateError);
    }
    if rc == COMPRESS_STEP_ERROR {
        return file_transfer_failure(state, FileTransferError.InflateError);
    }
    if rc == COMPRESS_STEP_DONE {
        state.gunzip.done = true;
        close_file_gunzip(state.gunzip);
        if produced > 0 {
            out.used = produced;
            return StreamStep.Chunk {
                flush: false,
                next: Wake.Ready,
            };
        }
        finish_file_transfer(state);
        return StreamStep.Done;
    }
    if produced > 0 {
        out.used = produced;
        return StreamStep.Chunk {
            flush: false,
            next: Wake.Ready,
        };
    }
    return StreamStep.Wait {
        wake: Wake.Ready,
    };
}
