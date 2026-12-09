namespace standalone;

const RELEASE_VERSION: const u8[:] = "source";
const RELEASE_REVISION: const u8[:] = "working-tree";

fn write_release_identity() {
    write_stdout(str("Release: ", RELEASE_VERSION, " (", RELEASE_REVISION, ")\n"));
}
