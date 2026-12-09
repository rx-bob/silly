#include "../../../../packages/tls/native/tickets.h"

typedef struct {
    int64_t *data;
    int64_t len;
} RotationOutput;

int64_t ticket_fixture_new(int64_t lifetime) {
    return silly_tls_ticket_shared_new(lifetime);
}

void ticket_fixture_free(int64_t handle) {
    silly_tls_ticket_shared_free(handle);
}

int64_t ticket_fixture_publish(int64_t handle, RotationOutput fields) {
    if (fields.len != 6) {
        return -1;
    }
    return tls_ticket_owner_rotate_at((TicketOwner *)(intptr_t)handle, fields.data[0],
        fields.data[1], fields.data[2], fields.data[3], fields.data[4], fields.data[5] != 0);
}

int64_t ticket_fixture_snapshot(int64_t handle, RotationOutput output) {
    TicketOwner *owner = (TicketOwner *)(intptr_t)handle;
    if (!owner || output.len != 5) {
        return 0;
    }
    if (!owner->writer || atomic_load(&owner->writer->version) != owner->publication_version * 2) {
        return 0;
    }
    output.data[0] = (int64_t)owner->set.count;
    output.data[1] = (int64_t)owner->publication_version;
    output.data[2] = owner->current_start >= 0 ? owner->current_start : 0;
    output.data[3] = 0;
    output.data[4] = 0;
    for (size_t i = 0; i < owner->set.count; ++i) {
        const TicketKey *key = &owner->set.keys[i];
        if (key->start == owner->current_start) {
            output.data[3] = key->issue_end;
            output.data[4] = key->accept_end;
        }
    }
    return 1;
}

int64_t ticket_fixture_select(int64_t handle, int64_t epoch, int64_t now, int64_t issuing) {
    TicketOwner *owner = (TicketOwner *)(intptr_t)handle;
    if (!owner) {
        return -1;
    }
    unsigned char name[TICKET_NAME_BYTES] = { 0 };
    const unsigned char *identifier = name;
    for (size_t i = 0; i < owner->set.count; ++i) {
        const TicketKey *key = &owner->set.keys[i];
        if (key->start == epoch) {
            identifier = key->name;
            break;
        }
    }
    TicketKey selected = { 0 };
    int result = tls_ticket_select_at(&owner->set, now, identifier, issuing != 0, &selected);
    OPENSSL_cleanse(&selected, sizeof(selected));
    return result;
}

int64_t ticket_fixture_count(int64_t cap, int64_t requested, int64_t resumed, int64_t available) {
    return (int64_t)tls_ticket_count((size_t)cap, (size_t)requested, resumed != 0, available != 0);
}

int64_t ticket_fixture_metadata(
    int64_t scope_equal, int64_t clock_ok, int64_t now, uint64_t issued, int64_t lifetime) {
    return tls_ticket_metadata_allowed(scope_equal != 0, clock_ok != 0, now, issued, lifetime);
}
