import { afterEach, describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';
import App from '../src/App.vue';
import { createApiClient } from '../src/api/client';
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

function makeBoardDashboard(): DashboardResponse {
  return {
    managedCount: 15,
    onlineCount: 2,
    pending: [
      {
        requestId: 'RQ-202',
        remoteAddress: '198.51.100.88',
        clientVersion: '0.3.0',
        fingerprint: '2C50DB12A5CC4122BCE04B905752A4DB91EE6E2AA7550FDE09FD4672008FB139',
        expiresAtUtc: '2026-12-27T09:10:00Z'
      }
    ],
    sessions: [
      {
        sessionId: 'S-10',
        computerName: 'WORK-NORTH-01',
        remoteAddress: '192.0.2.40',
        clientVersion: '0.3.0',
        owner: null,
        connectedAtUtc: '2026-12-27T08:50:00Z'
      },
      {
        sessionId: 'S-11',
        computerName: 'WORK-SOUTH-02',
        remoteAddress: '203.0.113.41',
        clientVersion: '0.3.0',
        owner: 'robin.eng',
        connectedAtUtc: '2026-12-27T08:52:00Z'
      }
    ]
  };
}

afterEach(() => {
  vi.useRealTimers();
});

describe('Board layout triage, approval reject/403, saved layout override, and session expiry', () => {
  it('supports board triage search, reject approval with 500 retry then 204, and claim/release in Layout B', async () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date('2026-12-27T09:00:00Z'));

    const initial = makeBoardDashboard();
    const afterReject = { ...initial, pending: [] };
    const afterRelease = {
      ...afterReject,
      sessions: afterReject.sessions.map((s) =>
        s.sessionId === 'S-11' ? { ...s, owner: null } : s
      )
    };

    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(
        jsonResponse({
          username: 'robin.eng',
          role: 'engineer',
          layout: 'board',
          csrfToken: 'csrf-b1'
        } satisfies UserProfile)
      )
      .mockResolvedValueOnce(jsonResponse(initial))
      // First reject returns transient 500 server error (keeps dialog open for retry)
      .mockResolvedValueOnce(emptyResponse(500))
      // Second reject returns 204
      .mockResolvedValueOnce(emptyResponse(204))
      .mockResolvedValueOnce(jsonResponse(afterReject))
      // Release S-11 -> 204
      .mockResolvedValueOnce(emptyResponse(204))
      .mockResolvedValueOnce(jsonResponse(afterRelease));

    const wrapper = mount(App, {
      props: { apiClient: createApiClient(fetchMock) },
      attachTo: document.body
    });
    await flushPromises();

    expect(wrapper.find('[data-testid="layout-board"]').exists()).toBe(true);
    expect(wrapper.find('[data-testid="board-lane-pending"]').text()).toContain('198.51.100.88');
    expect(wrapper.find('[data-testid="board-lane-unclaimed"]').text()).toContain('WORK-NORTH-01');
    expect(wrapper.find('[data-testid="board-lane-mine"]').text()).toContain('WORK-SOUTH-02');

    // Search filters board lanes
    await wrapper.find('[data-testid="session-search"]').setValue('SOUTH');
    expect(wrapper.find('[data-testid="board-lane-unclaimed"]').text()).not.toContain('WORK-NORTH-01');
    expect(wrapper.find('[data-testid="board-lane-mine"]').text()).toContain('WORK-SOUTH-02');
    await wrapper.find('[data-testid="session-search"]').setValue('');

    // Review pending request and test 403 then 204 on Reject
    await wrapper.find('[data-testid="review-approval-RQ-202"]').trigger('click');
    await flushPromises();

    const rejectBtn = document.body.querySelector<HTMLButtonElement>('[data-testid="approval-reject-btn"]');
    expect(rejectBtn).not.toBeNull();
    rejectBtn!.click();
    await flushPromises();

    expect(document.body.querySelector('[data-testid="approval-dialog-error"]')).not.toBeNull();

    // Retry reject -> 204 closes dialog and refreshes
    rejectBtn!.click();
    await flushPromises();
    expect(fetchMock.mock.calls[3][0]).toBe('/api/approvals/RQ-202/reject');
    expect(wrapper.find('[data-testid="board-lane-pending"]').text()).not.toContain('RQ-202');

    // Release mine session in board layout
    await wrapper.find('[data-testid="release-session-S-11"]').trigger('click');
    await flushPromises();
    expect(fetchMock.mock.calls[5][0]).toBe('/api/sessions/S-11/release');
    expect(wrapper.find('[data-testid="board-lane-mine"]').text()).not.toContain('WORK-SOUTH-02');

    wrapper.unmount();
  });

  it('honors saved personal layout over role default (engineer with saved table) and handles 401 session expiry', async () => {
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(
        jsonResponse({
          username: 'robin.eng',
          role: 'engineer',
          layout: 'table',
          csrfToken: 'csrf-b2'
        } satisfies UserProfile)
      )
      .mockResolvedValueOnce(jsonResponse(makeBoardDashboard()))
      // Claim returns 401 -> session expired -> returns to login screen
      .mockResolvedValueOnce(emptyResponse(401));

    const wrapper = mount(App, {
      props: { apiClient: createApiClient(fetchMock) }
    });
    await flushPromises();

    expect(wrapper.find('[data-testid="layout-table"]').exists()).toBe(true);

    await wrapper.find('[data-testid="claim-session-S-10"]').trigger('click');
    await flushPromises();

    expect(wrapper.find('[data-testid="login-view"]').exists()).toBe(true);
    expect(wrapper.find('[data-testid="login-error"]').exists()).toBe(true);
  });

  it('shows offline banner immediately when browser goes offline and clears when online', async () => {
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(
        jsonResponse({
          username: 'alex.lead',
          role: 'lead',
          layout: 'table',
          csrfToken: 'csrf-off1'
        } satisfies UserProfile)
      )
      .mockResolvedValueOnce(jsonResponse(makeBoardDashboard()));

    const wrapper = mount(App, {
      props: { apiClient: createApiClient(fetchMock) }
    });
    await flushPromises();

    expect(wrapper.find('[data-testid="offline-banner"]').exists()).toBe(false);

    window.dispatchEvent(new Event('offline'));
    await flushPromises();
    expect(wrapper.find('[data-testid="offline-banner"]').exists()).toBe(true);

    window.dispatchEvent(new Event('online'));
    await flushPromises();
    expect(wrapper.find('[data-testid="offline-banner"]').exists()).toBe(false);
  });

  it('isolates per-account layout and state across sign-out and sign-in of a different user', async () => {
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(
        jsonResponse({
          username: 'admin.one',
          role: 'admin',
          layout: 'table',
          csrfToken: 'csrf-u1'
        } satisfies UserProfile)
      )
      .mockResolvedValueOnce(jsonResponse(makeBoardDashboard()))
      .mockResolvedValueOnce(emptyResponse(204))
      .mockResolvedValueOnce(
        jsonResponse({
          username: 'robin.eng',
          role: 'engineer',
          layout: null,
          csrfToken: 'csrf-u2'
        } as unknown as UserProfile)
      )
      .mockResolvedValueOnce(jsonResponse(makeBoardDashboard()));

    const wrapper = mount(App, {
      props: { apiClient: createApiClient(fetchMock) }
    });
    await flushPromises();

    expect(wrapper.find('[data-testid="layout-table"]').exists()).toBe(true);

    await wrapper.find('[data-testid="sign-out-btn"]').trigger('click');
    await flushPromises();

    await wrapper.find('[data-testid="login-username"]').setValue('robin.eng');
    await wrapper.find('[data-testid="login-password"]').setValue('test-pass-2');
    await wrapper.find('form[data-testid="login-form"]').trigger('submit');
    await flushPromises();

    expect(wrapper.find('[data-testid="layout-board"]').exists()).toBe(true);
  });

  it('provides accessible labels and collapsible mobile button text in both headers plus concise EN search placeholder', async () => {
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(
        jsonResponse({
          username: 'admin.one',
          role: 'admin',
          layout: 'table',
          csrfToken: 'csrf-a11y'
        } satisfies UserProfile)
      )
      .mockResolvedValueOnce(jsonResponse(makeBoardDashboard()))
      .mockResolvedValueOnce(jsonResponse({ layout: 'board' }));

    const wrapper = mount(App, {
      props: { apiClient: createApiClient(fetchMock) }
    });
    await flushPromises();

    // Layout A checks
    for (const id of ['refresh-dashboard-btn', 'toggle-lang-btn', 'toggle-theme-btn', 'sign-out-btn']) {
      const btn = wrapper.find(`[data-testid="${id}"]`);
      expect(btn.exists()).toBe(true);
      expect(btn.attributes('aria-label')).toBeTruthy();
    }
    expect(wrapper.find('[data-testid="sign-out-btn"] .btn-label').exists()).toBe(true);
    expect(wrapper.find('[data-testid="toggle-lang-btn"] .btn-label').exists()).toBe(true);
    const searchA = wrapper.find<HTMLInputElement>('[data-testid="session-search"]');
    expect(searchA.attributes('placeholder')).toBe('Search host, IP, or owner');

    // Switch to Layout B and verify header accessibility & collapsible labels
    await wrapper.find('[data-testid="switch-layout-board"]').trigger('click');
    await flushPromises();
    expect(wrapper.find('[data-testid="layout-board"]').exists()).toBe(true);

    for (const id of ['refresh-dashboard-btn', 'toggle-lang-btn', 'toggle-theme-btn', 'sign-out-btn']) {
      const btn = wrapper.find(`[data-testid="${id}"]`);
      expect(btn.exists()).toBe(true);
      expect(btn.attributes('aria-label')).toBeTruthy();
    }
    expect(wrapper.find('[data-testid="sign-out-btn"] .btn-label').exists()).toBe(true);
    expect(wrapper.find('[data-testid="toggle-lang-btn"] .btn-label').exists()).toBe(true);
    const searchB = wrapper.find<HTMLInputElement>('[data-testid="session-search"]');
    expect(searchB.attributes('placeholder')).toBe('Search host, IP, or owner');
  });
});
