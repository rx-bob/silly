namespace silly;

import src.runtime.execution.executor_types;
import src.runtime.lifecycle.lifecycle_types;

struct LifecycleDriver<R, A> {
    plan: RoutePlan<R>,
    app: A&,
    control_epoch: i64 = 0,
    executor: ExecutorOwner = ExecutorOwner {
    },
    owner: Owner = Owner {
    },
}
