namespace virtual_host_subject;

import plans from "../../suites/virtual-host/virtual-host/plans";
import requests from "../../suites/virtual-host/virtual-host/requests";
import virtual_host_replay from "../../suites/virtual-host/virtual-host/replay";

fn verify(bundle: i64) {
    virtual_host_plans::verify_vhost_plans(bundle);
    virtual_host_replay::verify_vhost_selectors(bundle);
    virtual_host_requests::verify_vhost_requests(bundle);
}
