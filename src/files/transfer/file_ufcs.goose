import src.files.core.file_types;
import src.files.transfer.file_response;
import src.files.transfer.file_transfer;

fn file_response<A>(ctx: silly::Context<A, silly::FileTransfer> & , file: silly::OwnedFile&,
    options: silly::FileOptions = silly::FileOptions {
    }) -> silly::ResponseError {
    return silly::file_response(ctx, file, options);
}
