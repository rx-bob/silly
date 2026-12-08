(() => {
    const get = id => document.getElementById(id);
    const coverage = get('coverage');
    const pause = get('pause');
    const refresh = get('refresh');
    const url = get('json').href;
    let paused = false;
    let active;
    let last = Date.now();
    const text = value => value == null ? '—' : String(value);
    function cell(tag, value) {
        const node = document.createElement(tag);
        node.textContent = text(value);
        return node;
    }
    function workers(items) {
        const box = get('workers');
        if (!box) return;
        const rows = items.map(owner => {
            const row = document.createElement('div');
            row.className = 'worker';
            const meter = document.createElement('meter');
            meter.setAttribute('aria-label', 'Occupied stream slots');
            meter.min = 0;
            meter.max = Math.max(1, owner.h2_pool_capacity);
            meter.value = owner.h2_pool_used;
            row.append(cell('span', 'Worker ' + owner.owner), meter,
                cell('strong', owner.h2_pool_used + ' / ' + owner.h2_pool_capacity));
            return row;
        });
        box.replaceChildren(...rows);
    }
    function requests(items) {
        const box = get('requests');
        if (!box) return;
        const keys = ['owner', 'listener', 'connection', 'request', 'protocol', 'phase', 'age_ms'];
        box.replaceChildren(...items.map(item => {
            const row = document.createElement('tr');
            row.append(...keys.map(key => cell('td', key === 'age_ms' && item[key] < 0 ? '—' : item[key])));
            return row;
        }));
    }
    function metricRows(data) {
        return Object.entries(data).map(([key, value]) => {
            const row = document.createElement('tr');
            const title = cell('th', key.replaceAll('_', ' '));
            title.scope = 'row';
            row.append(title, cell('td', value));
            return row;
        });
    }
    function render(data) {
        for (const node of document.querySelectorAll('[data-value]')) {
            node.textContent = text(node.dataset.value.split('.').reduce((value, key) => value?.[key], data));
        }
        workers(data.main?.owners || []);
        requests(data.requests?.rows || []);
        for (const node of document.querySelectorAll('[data-metrics]')) {
            node.replaceChildren(...metricRows(data[node.dataset.metrics] || {}));
        }
        last = Date.now() - Math.max(0, data.age_ms);
        coverage.textContent = (data.complete ? 'Complete snapshot' : 'Partial snapshot') +
            ' · ' + data.owners_present + ' / ' + data.owners_expected + ' workers · ' +
            (data.age_ms < 0 ? 'age unavailable' : data.age_ms + ' ms old') +
            ' · missing [' + data.missing.join(', ') + '] · stale [' + data.stale.join(', ') + ']';
    }
    async function update() {
        if (active || document.hidden) return;
        const controller = new AbortController();
        active = controller;
        const timeout = setTimeout(() => controller.abort('timeout'), 5000);
        try {
            const response = await fetch(url, {
                cache: 'no-store', credentials: 'same-origin', signal: controller.signal
            });
            if (!response.ok) throw new Error();
            const data = await response.json();
            if (!controller.signal.aborted) render(data);
        } catch {
            if (controller.signal.reason !== 'paused') {
                coverage.textContent = 'Refresh failed · last snapshot ' +
                    Math.max(0, Math.round((Date.now() - last) / 1000)) + ' s ago';
            }
        } finally {
            clearTimeout(timeout);
            active = undefined;
        }
    }
    pause.hidden = refresh.hidden = false;
    pause.addEventListener('click', () => {
        paused = !paused;
        pause.textContent = paused ? 'Resume' : 'Pause';
        if (paused) active?.abort('paused');
        else update();
    });
    refresh.addEventListener('click', update);
    document.addEventListener('visibilitychange', () => {
        if (document.hidden) active?.abort('paused');
        else if (!paused) update();
    });
    setInterval(() => { if (!paused) update(); }, 3000);
})();
