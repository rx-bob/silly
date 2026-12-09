namespace tls_smoke;

import quill from "../../vendors/quill";
import silly from "../..";
import tls from "../../packages/tls";

import os;

import tls.tls;

fn check_map_paths(cert_path: const u8[:], key_path: const u8[:]) {
    let policy = silly_tls::Policy {
    };
    let credentials: silly_tls::Certificate[2] = [silly_tls::Certificate {
            chain: cert_path,
            key: key_path
        }, silly_tls::Certificate {
            chain: cert_path,
            key: key_path
        }];
    let duplicate_bindings: silly_tls::Binding[3] = [silly_tls::Binding {
            name: "a.example.com",
            certificate: 1
        }, silly_tls::Binding {
            name: "b.example.com",
            certificate: 0
        }, silly_tls::Binding {
            name: "B.Example.COM.",
            certificate: 1
        }];
    let dup_mapped, dup_err = silly_tls::prepare_certificates(silly_tls::Certificates {
            credentials: credentials,
            bindings: duplicate_bindings,
            default: 0
        }, policy);
    assert(dup_mapped.handle == 0);
    assert(dup_err.field == silly_tls::PolicyField.Duplicate);
    assert(dup_err.index == 2);
    assert(dup_err.detail == 1);
    let valid_bindings: silly_tls::Binding[2] = [silly_tls::Binding {
            name: "a.example.com",
            certificate: 0
        }, silly_tls::Binding {
            name: "b.example.com",
            certificate: 1
        }];
    let ok_mapped, ok_err = silly_tls::prepare_certificates(silly_tls::Certificates {
            credentials: credentials,
            bindings: valid_bindings,
            default: 1
        }, policy);
    assert(ok_mapped.handle != 0);
    assert(ok_err.field == silly_tls::PolicyField.None);
    silly_tls::free_context(ok_mapped);
}

fn check_ticket_policy(cert_path: const u8[:], key_path: const u8[:]) {
    let off, off_error = silly_tls::prepare_with_policy(cert_path, key_path, silly_tls::Policy {
            tickets: silly_tls::Tickets.Off
        });
    assert(off.handle != 0);
    assert(off_error.field == silly_tls::PolicyField.None);
    silly_tls::free_context(off);
    for lifetime in[1, 604800] {
        let context, error = silly_tls::prepare_with_policy(cert_path, key_path, silly_tls::Policy {
                tickets: silly_tls::Tickets.Internal {
                    lifetime_seconds: lifetime
                },
                max_tickets: 0
            });
        assert(context.handle != 0);
        assert(error.field == silly_tls::PolicyField.None);
        silly_tls::free_context(context);
    }
    for lifetime in[0, 604801] {
        let context, error = silly_tls::prepare_with_policy(cert_path, key_path, silly_tls::Policy {
                tickets: silly_tls::Tickets.Internal {
                    lifetime_seconds: lifetime
                }
            });
        assert(context.handle == 0);
        assert(error.field == silly_tls::PolicyField.Tickets);
    }
    for cap in[-1, 17] {
        let context, error = silly_tls::prepare_with_policy(cert_path, key_path, silly_tls::Policy {
                max_tickets: cap
            });
        assert(context.handle == 0);
        assert(error.field == silly_tls::PolicyField.Tickets);
    }
}

fn::main() {
    let c = silly_tls::prepare("", "");
    assert(c.handle == 0);
    let empty_certs = silly_tls::Certificates {
    };
    let policy = silly_tls::Policy {
    };
    let empty_mapped, empty_err = silly_tls::prepare_certificates(empty_certs, policy);
    assert(empty_mapped.handle == 0);
    assert(empty_err.field == silly_tls::PolicyField.Limit);
    let smoke_cert = "-----BEGIN CERTIFICATE-----\nMIICAzCCAagCCQC0uYjV8z0iqTAKBggqhkjOPQQDAjAPMQ0wCwYDVQQDDAR0ZXN0\nMB4XDTI2MTIwNTIyMzIzN1oXDTI2MTIwNjIyMzIzN1owDzENMAsGA1UEAwwEdGVz\ndDCCAUswggEDBgcqhkjOPQIBMIH3AgEBMCwGByqGSM49AQECIQD/////AAAAAQAA\nAAAAAAAAAAAAAP///////////////zBbBCD/////AAAAAQAAAAAAAAAAAAAAAP//\n/////////////AQgWsY12Ko6k+ez671VdpiGvGUdBrDMU7D2O848PifSYEsDFQDE\nnTYIhucEk2pmeOETnSa3gZ9+kARBBGsX0fLhLEJH+Lzm5WOkQPJ3A32BLeszoPSh\nOUXYmMKWT+NC4v4af5uO5+tKfA+eFivOM1drMV7Oy7ZAaDe/UfUCIQD/////AAAA\nAP//////////vOb6racXnoTzucrC/GMlUQIBAQNCAATkjGx6lLsrqOC/ut24EYTv\nbKbjepQvKuWSWZKp3foghVAiYGj6Utg8em7fIegDfv8XJcgfJ1KGuSmRYR1M8ker\nMAoGCCqGSM49BAMCA0kAMEYCIQCpDHlrxV8zjetsYT0prqWMLBBfjIl5Sn9hCkA6\nicFyhgIhAK++b58hC2U56Vk/YpgQb2x8Z1snKrdzsIVUaqqY5BwA\n-----END CERTIFICATE-----\n";
    let smoke_key = "-----BEGIN PRIVATE KEY-----\nMIIBeQIBADCCAQMGByqGSM49AgEwgfcCAQEwLAYHKoZIzj0BAQIhAP////8AAAAB\nAAAAAAAAAAAAAAAA////////////////MFsEIP////8AAAABAAAAAAAAAAAAAAAA\n///////////////8BCBaxjXYqjqT57PrvVV2mIa8ZR0GsMxTsPY7zjw+J9JgSwMV\nAMSdNgiG5wSTamZ44ROdJreBn36QBEEEaxfR8uEsQkf4vOblY6RA8ncDfYEt6zOg\n9KE5RdiYwpZP40Li/hp/m47n60p8D54WK84zV2sxXs7LtkBoN79R9QIhAP////8A\nAAAA//////////+85vqtpxeehPO5ysL8YyVRAgEBBG0wawIBAQQgQk43d8+QZJGW\nv+c1e9MOxZzjYsvDi5vACao2iM0U+OqhRANCAATkjGx6lLsrqOC/ut24EYTvbKbj\nepQvKuWSWZKp3foghVAiYGj6Utg8em7fIegDfv8XJcgfJ1KGuSmRYR1M8ker\n-----END PRIVATE KEY-----\n";
    let cert_path = "/tmp/silly_tls_smoke_cert.pem";
    let key_path = "/tmp/silly_tls_smoke_key.pem";
    assert(write_file(cert_path, smoke_cert));
    assert(write_file(key_path, smoke_key));
    tls_smoke::check_map_paths(cert_path, key_path);
    tls_smoke::check_ticket_policy(cert_path, key_path);
    assert(delete_file(cert_path));
    assert(delete_file(key_path));
}
