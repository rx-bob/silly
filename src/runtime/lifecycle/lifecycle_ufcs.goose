import src.runtime.lifecycle.lifecycle_types;

fn is_serialized(owner: silly::Owner, lane: u8[:]) -> bool {
    return silly::is_serialized(owner, lane);
}
