import { describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';
import App from '../src/App.vue';
import { createApiClient } from '../src/api/client';
import { createCentralStore } from '../src/state/useCentralStore';
import type { DashboardResponse, UserProfile } from '../src/types/api';

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' }
  });
}

function emptyResponse(status = 204): Response {
  return new Response(null, { status });
}

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

const emptyDashboard: DashboardResponse = {
  managedCount: 0,
  onlineCount: 0,
  pending: [],
  sessions: []
};

const snapA = {
  id: 'snap-rev-a',
  sessionId: 'sess-1',
  deviceId: 'dev-1',
  computerName: 'WS-REV-01',
  groupId: 'grp-east',
  generation: 2,
  capturedAtUtc: '2026-12-27T20:00:00Z',
  reason: 'manual',
  ticket: 'INC-101',
  hasDetails: true
};

const snapB = {
  id: 'snap-rev-b',
  sessionId: 'sess-1',
  deviceId: 'dev-1',
  computerName: 'WS-REV-01',
  groupId: 'grp-east',
  generation: 1,
  capturedAtUtc: '2026-12-27T19:00:00Z',
  reason: 'manual',
  ticket: 'INC-100',
  hasDetails: true
};

const snapC = {
  id: 'snap-rev-c',
  sessionId: 'sess-2',
  deviceId: 'dev-1',
  computerName: 'WS-REV-01',
  groupId: 'grp-east',
  generation: 3,
  capturedAtUtc: '2026-12-27T21:00:00Z',
  reason: 'manual',
  ticket: 'INC-102',
  hasDetails: true
};

function makeDetail(row: typeof snapA, cpu = 25) {
  return {
    snapshot: row,
    overview: {
      windowsVersion: 'Windows 11 Enterprise',
      windowsBuild: '26100',
      osArchitecture: 'x64',
      uptimeSeconds: 10000,
      collectedAtUtc: row.capturedAtUtc,
      summary: {
        cpuPercent: cpu,
        memoryTotalBytes: 16 * 1024 ** 3,
        memoryAvailableBytes: 8 * 1024 ** 3,
        systemDriveTotalBytes: 512 * 1024 ** 3,
        systemDriveFreeBytes: 256 * 1024 ** 3,
        processCount: 100,
        serviceCount: 200,
        runningServiceCount: 90,
        adapterCount: 2,
        upAdapterCount: 1,
        systemErrorCount: 0,
        applicationErrorCount: 0
      }
    },
    details: null,
    work: {
      ticket: row.ticket,
      notes: `Note for ${row.id}`,
      revision: 1,
      updatedAtUtc: row.capturedAtUtc,
      updatedBy: 'alex.eng'
    }
  };
}

describe('M5 UI review regressions: history detail & comparison invalidation', () => {
  it('closes active detail/comparison panels and cancels in-flight detail/compare loads on list refresh or page change', async () => {
    let listCalls = 0;
    const slowDetail = deferred<Response>();
    const slowCompareA = deferred<Response>();
    const slowCompareB = deferred<Response>();
    let detailCallCount = 0;

    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method ?? 'GET').toUpperCase();
      if (method === 'GET' && url === '/api/me') {
        return jsonResponse({
          username: 'alex.eng',
          role: 'engineer',
          layout: 'table',
          csrfToken: 'csrf-m5-rev1'
        } satisfies UserProfile);
      }
      if (method === 'GET' && url === '/api/dashboard') {
        return jsonResponse(emptyDashboard);
      }
      if (method === 'GET' && url.startsWith('/api/history?')) {
        listCalls += 1;
        if (listCalls === 1) {
          return jsonResponse({
            items: [snapA, snapB],
            totalCount: 30,
            offset: 0,
            limit: 25,
            nextOffset: 25
          });
        }
        // List refresh after device moved out of scope or snapshots expired -> empty list!
        return jsonResponse({
          items: [],
          totalCount: 0,
          offset: 0,
          limit: 25,
          nextOffset: null
        });
      }
      if (method === 'GET' && url === '/api/history/snap-rev-a') {
        detailCallCount += 1;
        if (detailCallCount === 1) {
          return jsonResponse(makeDetail(snapA, 35));
        }
        if (detailCallCount === 2) {
          return jsonResponse(makeDetail(snapA, 35));
        }
        if (detailCallCount === 3) {
          return slowDetail.promise;
        }
        return slowCompareA.promise;
      }
      if (method === 'GET' && url === '/api/history/snap-rev-b') {
        if (detailCallCount <= 2) {
          return jsonResponse(makeDetail(snapB, 20));
        }
        return slowCompareB.promise;
      }
      throw new Error(`Unexpected fetch: ${method} ${url}`);
    });

    const store = createCentralStore(createApiClient(fetchMock));
    await store.restoreSession();
    await store.selectSection('history');

    // Open detail & comparison initially
    await store.openHistorySnapshot('snap-rev-a');
    expect(store.activeHistoryDetail.value?.snapshot.id).toBe('snap-rev-a');

    // Refresh list (now empty due to lost group scope / expiry) -> MUST close detail immediately!
    await store.refreshHistory();
    expect(store.historyItems.value).toHaveLength(0);
    expect(store.activeHistoryDetail.value).toBeNull();
    expect(store.historyComparePair.value).toBeNull();

    // Now test comparison open + page change / refresh invalidating both active AND in-flight loads
    await store.compareHistorySnapshots('snap-rev-a', 'snap-rev-b');
    expect(store.historyComparePair.value).not.toBeNull();

    const pSlowDetail = store.openHistorySnapshot('snap-rev-a');
    const pSlowCompare = store.compareHistorySnapshots('snap-rev-a', 'snap-rev-b');

    // Page change / refresh runs while detail & compare are in flight
    await store.refreshHistory({ offset: 25 });
    expect(store.activeHistoryDetail.value).toBeNull();
    expect(store.historyComparePair.value).toBeNull();

    // Late detail/compare resolve after refresh -> MUST be ignored!
    slowDetail.resolve(jsonResponse(makeDetail(snapA, 35)));
    slowCompareA.resolve(jsonResponse(makeDetail(snapA, 35)));
    slowCompareB.resolve(jsonResponse(makeDetail(snapB, 20)));

    expect(await pSlowDetail).toBe(false);
    expect(await pSlowCompare).toBe(false);
    expect(store.activeHistoryDetail.value).toBeNull();
    expect(store.historyComparePair.value).toBeNull();
  });

  it('closes and invalidates both detail and comparison panels when opening another snapshot or pair', async () => {
    const slowDetailA = deferred<Response>();
    const slowCompareB = deferred<Response>();
    let aCalls = 0;

    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method ?? 'GET').toUpperCase();
      if (method === 'GET' && url === '/api/me') {
        return jsonResponse({
          username: 'alex.eng',
          role: 'engineer',
          layout: 'table',
          csrfToken: 'csrf-m5-rev2'
        } satisfies UserProfile);
      }
      if (method === 'GET' && url === '/api/dashboard') {
        return jsonResponse(emptyDashboard);
      }
      if (method === 'GET' && url.startsWith('/api/history?')) {
        return jsonResponse({
          items: [snapA, snapB, snapC],
          totalCount: 3,
          offset: 0,
          limit: 25,
          nextOffset: null
        });
      }
      if (method === 'GET' && url === '/api/history/snap-rev-a') {
        aCalls += 1;
        if (aCalls === 1) return slowDetailA.promise;
        return jsonResponse(makeDetail(snapA, 30));
      }
      if (method === 'GET' && url === '/api/history/snap-rev-b') {
        return slowCompareB.promise;
      }
      if (method === 'GET' && url === '/api/history/snap-rev-c') {
        return jsonResponse(makeDetail(snapC, 45));
      }
      throw new Error(`Unexpected fetch: ${method} ${url}`);
    });

    const store = createCentralStore(createApiClient(fetchMock));
    await store.restoreSession();
    await store.selectSection('history');

    // Start slow detail A, then open comparison (A vs B) -> cancels slow detail A!
    const pSlowA = store.openHistorySnapshot('snap-rev-a');
    const pCompare = store.compareHistorySnapshots('snap-rev-a', 'snap-rev-b');

    slowDetailA.resolve(jsonResponse(makeDetail(snapA, 30)));
    expect(await pSlowA).toBe(false);
    expect(store.activeHistoryDetail.value).toBeNull();

    // Finish comparison (A vs B)
    slowCompareB.resolve(jsonResponse(makeDetail(snapB, 20)));
    expect(await pCompare).toBe(true);
    expect(store.historyComparePair.value).not.toBeNull();

    // Opening another snapshot C MUST close/clear the active comparison panel too!
    expect(await store.openHistorySnapshot('snap-rev-c')).toBe(true);
    expect(store.activeHistoryDetail.value?.snapshot.id).toBe('snap-rev-c');
    expect(store.historyComparePair.value).toBeNull();
  });

  it('clears stale results in both panels on 403 or 404 when loading detail or comparison', async () => {
    let snapCStatus: 200 | 404 | 403 = 404;

    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method ?? 'GET').toUpperCase();
      if (method === 'GET' && url === '/api/me') {
        return jsonResponse({
          username: 'alex.eng',
          role: 'engineer',
          layout: 'board',
          csrfToken: 'csrf-m5-rev3'
        } satisfies UserProfile);
      }
      if (method === 'GET' && url === '/api/dashboard') {
        return jsonResponse(emptyDashboard);
      }
      if (method === 'GET' && url.startsWith('/api/history?')) {
        return jsonResponse({
          items: [snapA, snapB, snapC],
          totalCount: 3,
          offset: 0,
          limit: 25,
          nextOffset: null
        });
      }
      if (method === 'GET' && url === '/api/history/snap-rev-a') {
        return jsonResponse(makeDetail(snapA, 30));
      }
      if (method === 'GET' && url === '/api/history/snap-rev-b') {
        return jsonResponse(makeDetail(snapB, 20));
      }
      if (method === 'GET' && url === '/api/history/snap-rev-c') {
        if (snapCStatus === 404) return emptyResponse(404);
        if (snapCStatus === 403) return emptyResponse(403);
        return jsonResponse(makeDetail(snapC, 45));
      }
      throw new Error(`Unexpected fetch: ${method} ${url}`);
    });

    const wrapper = mount(App, {
      props: { apiClient: createApiClient(fetchMock) },
      attachTo: document.body
    });
    await flushPromises();

    await wrapper.find('[data-testid="nav-section-history"]').trigger('click');
    await flushPromises();

    // Open snapA detail successfully
    await wrapper.find('[data-testid="history-view-btn-snap-rev-a"]').trigger('click');
    await flushPromises();
    expect(wrapper.find('[data-testid="history-detail-panel"]').exists()).toBe(true);

    // Click snapC which returns 404 (expired / moved out of scope) -> stale snapA MUST disappear!
    await wrapper.find('[data-testid="history-view-btn-snap-rev-c"]').trigger('click');
    await flushPromises();
    expect(wrapper.find('[data-testid="history-detail-panel"]').exists()).toBe(false);
    expect(wrapper.find('[data-testid="history-detail-error"]').exists()).toBe(true);

    // Compare A vs B succeeds, then compare A vs C (404) -> stale A vs B comparison MUST disappear!
    await wrapper.find('[data-testid="history-compare-select-snap-rev-a"]').setValue(true);
    await wrapper.find('[data-testid="history-compare-select-snap-rev-b"]').setValue(true);
    await wrapper.find('[data-testid="history-compare-btn"]').trigger('click');
    await flushPromises();
    expect(wrapper.find('[data-testid="history-compare-panel"]').exists()).toBe(true);

    await wrapper.find('[data-testid="history-compare-select-snap-rev-b"]').setValue(false);
    await wrapper.find('[data-testid="history-compare-select-snap-rev-c"]').setValue(true);
    await wrapper.find('[data-testid="history-compare-btn"]').trigger('click');
    await flushPromises();
    expect(wrapper.find('[data-testid="history-compare-panel"]').exists()).toBe(false);
    expect(wrapper.find('[data-testid="history-compare-error"]').exists()).toBe(true);

    // 403 on detail clears entire cached history list & panels
    snapCStatus = 403;
    await wrapper.find('[data-testid="history-view-btn-snap-rev-c"]').trigger('click');
    await flushPromises();
    expect(wrapper.find('[data-testid="history-detail-panel"]').exists()).toBe(false);
    expect(wrapper.find('[data-testid="history-compare-panel"]').exists()).toBe(false);
    expect(wrapper.find('[data-testid="history-list"]').exists()).toBe(false);
    expect(wrapper.find('[data-testid="history-error"]').exists()).toBe(true);

    wrapper.unmount();
  });

  it('prevents delayed history list, detail, and comparison responses from restoring after navigating away and back', async () => {
    const slowList = deferred<Response>();
    const slowDetail = deferred<Response>();
    const slowCompareA = deferred<Response>();
    const slowCompareB = deferred<Response>();
    let listCalls = 0;

    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method ?? 'GET').toUpperCase();
      if (method === 'GET' && url === '/api/me') {
        return jsonResponse({
          username: 'alex.eng',
          role: 'engineer',
          layout: 'table',
          csrfToken: 'csrf-m5-rev4'
        } satisfies UserProfile);
      }
      if (method === 'GET' && url === '/api/dashboard') {
        return jsonResponse(emptyDashboard);
      }
      if (method === 'GET' && url.startsWith('/api/history?')) {
        listCalls += 1;
        if (listCalls === 1) return slowList.promise;
        // Second visit returns empty
        return jsonResponse({
          items: [],
          totalCount: 0,
          offset: 0,
          limit: 25,
          nextOffset: null
        });
      }
      if (method === 'GET' && url === '/api/history/snap-rev-a') {
        return slowDetail.promise;
      }
      if (method === 'GET' && url === '/api/history/snap-rev-b') {
        return slowCompareB.promise;
      }
      if (method === 'GET' && url === '/api/history/snap-rev-c') {
        return slowCompareA.promise;
      }
      throw new Error(`Unexpected fetch: ${method} ${url}`);
    });

    const store = createCentralStore(createApiClient(fetchMock));
    await store.restoreSession();

    // Open history (slow list #1), kick off slow detail & slow compare, then navigate away AND back!
    const pList1 = store.selectSection('history');
    const pDetail = store.openHistorySnapshot('snap-rev-a');
    const pCompare = store.compareHistorySnapshots('snap-rev-c', 'snap-rev-b');

    await store.selectSection('workspace');
    await store.selectSection('history');

    // Now resolve all old delayed promises while back on 'history'
    slowList.resolve(
      jsonResponse({
        items: [snapA],
        totalCount: 1,
        offset: 0,
        limit: 25,
        nextOffset: null
      })
    );
    slowDetail.resolve(jsonResponse(makeDetail(snapA, 30)));
    slowCompareA.resolve(jsonResponse(makeDetail(snapC, 45)));
    slowCompareB.resolve(jsonResponse(makeDetail(snapB, 20)));

    await pList1;
    expect(await pDetail).toBe(false);
    expect(await pCompare).toBe(false);
    expect(store.historyItems.value).toHaveLength(0);
    expect(store.activeHistoryDetail.value).toBeNull();
    expect(store.historyComparePair.value).toBeNull();
  });

  it('renders short mode option labels and separate bilingual retention/range help in AdminHistoryPanel', async () => {
    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method ?? 'GET').toUpperCase();
      if (method === 'GET' && url === '/api/me') {
        return jsonResponse({
          username: 'admin.one',
          role: 'admin',
          layout: 'table',
          csrfToken: 'csrf-m5-help'
        } satisfies UserProfile);
      }
      if (method === 'GET' && url === '/api/dashboard') {
        return jsonResponse(emptyDashboard);
      }
      if (method === 'GET' && url === '/api/admin/history') {
        return jsonResponse({
          settings: {
            mode: 'timeline',
            overviewDays: 90,
            detailsDays: 30,
            auditDays: 180,
            mcpDays: 90,
            cleanupHourUtc: 19
          },
          users: [],
          usage: {
            snapshotCount: 2,
            snapshotBytes: 4096,
            auditCount: 10,
            lastCleanupAtUtc: null
          }
        });
      }
      throw new Error(`Unexpected fetch: ${method} ${url}`);
    });

    const wrapper = mount(App, {
      props: { apiClient: createApiClient(fetchMock) },
      attachTo: document.body
    });
    await flushPromises();

    await wrapper.find('[data-testid="nav-section-admin-history"]').trigger('click');
    await flushPromises();

    // English: short select option labels + separate wrapping retention/range help
    const modeSelect = wrapper.find('[data-testid="admin-history-mode-select"]');
    const enOptions = modeSelect.findAll('option').map((o) => o.text());
    expect(enOptions.every((t) => !t.includes('—') && t.length <= 24)).toBe(true);

    const helpEn = wrapper.find('[data-testid="admin-history-retention-help"]');
    expect(helpEn.exists()).toBe(true);
    expect(helpEn.text()).toContain('future saves');
    expect(helpEn.text()).toContain('replaces');
    expect(helpEn.text()).toContain('multiple');
    expect(helpEn.text()).toContain('1–3650');

    // Switch to Chinese -> verify short ZH options and separate ZH retention/range help
    await wrapper.find('[data-testid="toggle-lang-btn"]').trigger('click');
    await flushPromises();

    const zhOptions = wrapper
      .find('[data-testid="admin-history-mode-select"]')
      .findAll('option')
      .map((o) => o.text());
    expect(zhOptions.every((t) => !t.includes('—') && t.length <= 20)).toBe(true);

    const helpZh = wrapper.find('[data-testid="admin-history-retention-help"]');
    expect(helpZh.text()).toContain('仅停止后续新保存');
    expect(helpZh.text()).toContain('覆盖');
    expect(helpZh.text()).toContain('多条');
    expect(helpZh.text()).toContain('1–3650');

    wrapper.unmount();
  });
});
