namespace silly_connect_ops;

import src.tunnel.connect.connect_addr;
import src.tunnel.connect.connect_eyeballs;

struct ConnectDialOps {
}

fn dial(d: ConnectDialOps, ep: silly_transport::Endpoint, fd: i32&, err: i32&) -> silly::ConnectDialStatus {
    err = 0;
    fd = -1;
    var ip_buf: u8[..46] = [];
    if !silly::format_connect_endpoint_ip(ep, ip_buf) {
        return silly::ConnectDialStatus.Error;
    }
    let res = silly_transport::connect(ip_buf[..], ep.port);
    if res.status == silly_transport::IoStatus.Ready {
        fd = res.descriptor.fd;
        return silly::ConnectDialStatus.Ready;
    }
    if res.status == silly_transport::IoStatus.WouldBlock {
        fd = res.descriptor.fd;
        return silly::ConnectDialStatus.Pending;
    }
    err = res.error;
    return silly::ConnectDialStatus.Error;
}

struct ConnectFinishOps {
}

fn finish(f: ConnectFinishOps, fd: i32, err: i32&) -> silly::ConnectDialStatus {
    let res = silly_transport::finish_connect(silly_transport::Descriptor {
        fd: fd,
        ..
    });
    if res.status == silly_transport::IoStatus.Ready {
        err = 0;
        return silly::ConnectDialStatus.Ready;
    }
    err = res.error;
    return silly::ConnectDialStatus.Error;
}

struct ConnectCloseOps {
}

fn close(c: ConnectCloseOps, fd: i32) {
    var desc = silly_transport::Descriptor {
        fd: fd,
        ..
    };
    silly_transport::close(desc);
}
