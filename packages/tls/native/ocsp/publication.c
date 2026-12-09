#include "ocsp_internal.h"
#include <stdlib.h>
#include <string.h>

enum OcspInstallDecision { OCSP_INSTALL_NEW = 0, OCSP_INSTALL_SAME = 1, OCSP_INSTALL_STALE = 2 };

static enum OcspInstallDecision order_observation(
    tls_ocsp_member *member, const ocsp_observation *observation, int64_t valid_until) {
    if (!member->has_observation || observation->this_update > member->newest_update) {
        return OCSP_INSTALL_NEW;
    }
    if (observation->this_update < member->newest_update) {
        return OCSP_INSTALL_STALE;
    }
    if (observation->status == 0) {
        if (member->last_status != 0 || !member->has_good) {
            return OCSP_INSTALL_STALE;
        }
        if (valid_until < member->valid_until) {
            member->valid_until = valid_until;
        }
        return OCSP_INSTALL_SAME;
    }
    if (member->last_status != 0) {
        if (observation->status == member->last_status) {
            return OCSP_INSTALL_SAME;
        }
        return OCSP_INSTALL_STALE;
    }
    return OCSP_INSTALL_NEW;
}

static unsigned char *install_observation(tls_ocsp_member *member, tls_ocsp_verified *verified,
    unsigned char *copy, int64_t valid_until) {
    const ocsp_observation *observation = &verified->observation;
    unsigned char *old = member->der;
    member->der = copy;
    member->der_length = 0;
    member->has_good = 0;
    member->valid_until = -1;
    if (copy) {
        member->der_length = verified->der_length;
        member->this_update = observation->this_update;
        member->valid_until = valid_until;
        member->has_good = 1;
    }
    member->has_observation = 1;
    member->newest_update = observation->this_update;
    member->last_status = (int)observation->status;
    return old;
}

int64_t tls_ocsp_commit(int64_t member_handle, int64_t verified_handle, int64_t accept_good) {
    tls_ocsp_member *member = (tls_ocsp_member *)(intptr_t)member_handle;
    tls_ocsp_verified *verified = (tls_ocsp_verified *)(intptr_t)verified_handle;
    if (!member || !verified || verified->magic != OCSP_VERIFIED_MAGIC ||
        verified->owner != member) {
        return 0;
    }
    const ocsp_observation *observation = &verified->observation;
    if ((accept_good && observation->status != 0) || (!accept_good && observation->status == 0)) {
        return 0;
    }
    int64_t valid_until = observation->certificate_expiry;
    if (observation->next_update < valid_until) {
        valid_until = observation->next_update;
    }
    unsigned char *copy = NULL;
    if (accept_good) {
        copy = malloc(verified->der_length);
        if (!copy) {
            return 0;
        }
        memcpy(copy, verified->der, verified->der_length);
    }
    pthread_mutex_lock(&member->lock);
    enum OcspInstallDecision decision = order_observation(member, observation, valid_until);
    if (decision == OCSP_INSTALL_NEW) {
        unsigned char *old = install_observation(member, verified, copy, valid_until);
        copy = old;
        decision = OCSP_INSTALL_SAME;
    }
    pthread_mutex_unlock(&member->lock);
    free(copy);
    verified->magic = 0;
    free(verified);
    return decision;
}

int64_t tls_ocsp_discard(int64_t handle) {
    tls_ocsp_verified *verified = (tls_ocsp_verified *)(intptr_t)handle;
    if (!verified || verified->magic != OCSP_VERIFIED_MAGIC) {
        return 0;
    }
    verified->magic = 0;
    free(verified);
    return 1;
}

int64_t tls_ocsp_clear(int64_t handle) {
    tls_ocsp_member *m = (tls_ocsp_member *)(intptr_t)handle;
    if (!m) {
        return 0;
    }
    pthread_mutex_lock(&m->lock);
    unsigned char *old = m->der;
    m->der = NULL;
    m->der_length = 0;
    m->has_good = 0;
    m->valid_until = -1;
    pthread_mutex_unlock(&m->lock);
    free(old);
    return 1;
}

int64_t tls_ocsp_select(int64_t handle, int64_t now, tls_bytes output) {
    tls_ocsp_member *m = (tls_ocsp_member *)(intptr_t)handle;
    if (!m || now < 0) {
        return 0;
    }
    pthread_mutex_lock(&m->lock);
    if (!m->has_good || now < m->this_update || now >= m->valid_until) {
        pthread_mutex_unlock(&m->lock);
        return 0;
    }
    if (output.len < (int64_t)m->der_length || !output.data) {
        int64_t needed = (int64_t)m->der_length;
        pthread_mutex_unlock(&m->lock);
        return needed;
    }
    memcpy(output.data, m->der, m->der_length);
    int64_t copied = (int64_t)m->der_length;
    pthread_mutex_unlock(&m->lock);
    return copied;
}

int64_t silly_tls_ocsp_commit(int64_t member, int64_t verified, int64_t accept_good) {
    return tls_ocsp_commit(member, verified, accept_good);
}

int64_t silly_tls_ocsp_discard(int64_t verified) {
    return tls_ocsp_discard(verified);
}

int64_t silly_tls_ocsp_clear(int64_t member) {
    return tls_ocsp_clear(member);
}

int64_t silly_tls_ocsp_select(int64_t member, int64_t now, tls_bytes output) {
    return tls_ocsp_select(member, now, output);
}
