namespace silly;

import std;

import src.observability.status.types;

fn status_histogram_add(histogram: StatusHistogram&, value: i64) {
    if value < 0 {
        return;
    }
    if histogram.count == 0 {
        histogram.minimum = value;
    }
    histogram.minimum = min(histogram.minimum, value);
    histogram.maximum = max(histogram.maximum, value);
    histogram.count = status_add(histogram.count, 1);
    histogram.sum_ms = status_add(histogram.sum_ms, value);
    var bucket = 0;
    var upper = 0;
    while bucket < STATUS_BUCKET_COUNT - 1 && value > upper {
        bucket += 1;
        upper = if upper == 0 {
            1
        } else {
            upper * 2
        };
    }
    histogram.bins[bucket] = status_add(histogram.bins[bucket], 1);
}

fn status_histogram_merge(target: StatusHistogram&, frame: StatusHistogram) {
    if frame.count == 0 {
        return;
    }
    if target.count == 0 {
        target.minimum = frame.minimum;
    } else {
        target.minimum = min(target.minimum, frame.minimum);
    }
    target.maximum = max(target.maximum, frame.maximum);
    target.count = status_add(target.count, frame.count);
    target.sum_ms = status_add(target.sum_ms, frame.sum_ms);
    for index in STATUS_BUCKET_COUNT {
        target.bins[index] = status_add(target.bins[index], frame.bins[index]);
    }
}

fn status_percentile(histogram: StatusHistogram, percent: i64) -> i64 {
    if histogram.count == 0 {
        return 0;
    }
    let rank = histogram.count / 100 * percent + (histogram.count % 100 * percent + 99) / 100;
    var total = 0;
    var upper = 0;
    for index in STATUS_BUCKET_COUNT {
        total = status_add(total, histogram.bins[index]);
        if total >= rank {
            return if index == STATUS_BUCKET_COUNT - 1 {
                histogram.maximum
            } else {
                min(upper, histogram.maximum)
            };
        }
        upper = if upper == 0 {
            1
        } else {
            upper * 2
        };
    }
    return histogram.maximum;
}
