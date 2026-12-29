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

function makeDashboard(overrides: Partial<DashboardResponse> = {}): DashboardResponse {
  return {
    managedCount: 120,
    onlineCount: 3,
    pending: [
      {
        requestId: 'RQ-9001',
        remoteAddress: '192.0.2.55',
        clientVersion: '0.3.0',
        fingerprint: '4F98A30CA5CC4122BCE04B905752A4DB91EE6E2AA7550FDE09FD4672008FB139',
        expiresAtUtc: '2026-12-27T09:05:00Z'
      }
    ],
    sessions: [
      {
        sessionId: 'S-1',
        computerName: 'NODE-ALPHA-01',
        remoteAddress: '192.0.2.10',
        clientVersion: '0.3.0',
        owner: null,
        connectedAtUtc: '2026-12-27T08:30:00Z'
      },
      {
        sessionId: 'S-2',
        computerName: 'NODE-BETA-02',
        remoteAddress: '198.51.100.20',
        clientVersion: '0.3.0',
        owner: 'alex.lead',
        connectedAtUtc: '2026-12-27T08:40:00Z'
      },
      {
        sessionId: 'S-3',
        computerName: 'NODE-GAMMA-03',
        remoteAddress: '203.0.113.30',
        clientVersion: '0.3.0',
        owner: 'jamie.eng',
        connectedAtUtc: '2026-12-27T08:45:00Z'
      }
    ],
    ...overrides
  };
}

afterEach(() => {
  vi.useRealTimers();
});

describe('Dashboard, approvals, claim/release, authorization, i18n, and theme', () => {
  it('filters sessions by tab and search query, refreshes from API, and supports EN/ZH & dark mode', async () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date('2026-12-27T09:00:00Z'));

    const initial = makeDashboard();
    const refreshed = makeDashboard({ managedCount: 125, onlineCount: 4 });

    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(
        jsonResponse({
          username: 'alex.lead',
          role: 'lead',
          layout: 'table',
          csrfToken: 'csrf-lead'
        } satisfies UserProfile)
      )
      .mockResolvedValueOnce(jsonResponse(initial))
      .mockResolvedValueOnce(jsonResponse(refreshed));

    const wrapper = mount(App, {
      props: { apiClient: createApiClient(fetchMock) }
    });
    await flushPromises();

    // Metrics reflect API values
    expect(wrapper.find('[data-testid="metric-managed"]').text()).toContain('120');
    expect(wrapper.find('[data-testid="metric-online"]').text()).toContain('3');
    expect(wrapper.find('[data-testid="metric-pending"]').text()).toContain('1');
    expect(wrapper.find('[data-testid="metric-mine"]').text()).toContain('1');

    // UTC ISO timestamps displayed
    expect(wrapper.text()).toContain('2026-12-27T08:30:00Z');

    // Search filters rows
    await wrapper.find('[data-testid="session-search"]').setValue('BETA');
    expect(wrapper.findAll('[data-testid="session-row"]').length).toBe(1);
    expect(wrapper.text()).toContain('NODE-BETA-02');

    // No matches shows empty filter state
    await wrapper.find('[data-testid="session-search"]').setValue('NONEXISTENT-HOST');
    expect(wrapper.findAll('[data-testid="session-row"]').length).toBe(0);
    expect(wrapper.find('[data-testid="sessions-empty"]').exists()).toBe(true);

    // Clear search & filter by Unclaimed
    await wrapper.find('[data-testid="session-search"]').setValue('');
    await wrapper.find('[data-testid="filter-unclaimed"]').trigger('click');
    expect(wrapper.findAll('[data-testid="session-row"]').length).toBe(1);
    expect(wrapper.text()).toContain('NODE-ALPHA-01');

    // Manual refresh hits GET /api/dashboard
    await wrapper.find('[data-testid="refresh-dashboard-btn"]').trigger('click');
    await flushPromises();
    expect(wrapper.find('[data-testid="metric-managed"]').text()).toContain('125');

    // Toggle theme (light <-> dark)
    const initialDark = document.documentElement.classList.contains('dark');
    await wrapper.find('[data-testid="toggle-theme-btn"]').trigger('click');
    expect(document.documentElement.classList.contains('dark')).toBe(!initialDark);

    // Toggle language (EN <-> ZH)
    const initialLang = document.documentElement.lang;
    await wrapper.find('[data-testid="toggle-lang-btn"]').trigger('click');
    expect(document.documentElement.lang).not.toBe(initialLang);
  });

  it('enforces fingerprint verification and expiry inside Approval Dialog and calls approve/reject APIs', async () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date('2026-12-27T09:04:50Z'));

    const initial = makeDashboard();
    const afterApprove = makeDashboard({ pending: [] });

    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(
        jsonResponse({
          username: 'alex.lead',
          role: 'lead',
          layout: 'table',
          csrfToken: 'csrf-ap1'
        } satisfies UserProfile)
      )
      .mockResolvedValueOnce(jsonResponse(initial))
      .mockResolvedValueOnce(emptyResponse(204))
      .mockResolvedValueOnce(jsonResponse(afterApprove));

    const wrapper = mount(App, {
      props: { apiClient: createApiClient(fetchMock) },
      attachTo: document.body
    });
    await flushPromises();

    // Open approval dialog
    await wrapper.find('[data-testid="review-approval-RQ-9001"]').trigger('click');
    await flushPromises();

    const dialog = document.body.querySelector('[data-testid="approval-dialog"]');
    expect(dialog).not.toBeNull();
    expect(dialog?.textContent).toContain('RQ-9001');
    expect(dialog?.textContent).toContain('192.0.2.55');
    expect(dialog?.textContent).toContain('4F98A30C');
    expect(dialog?.textContent).toContain('2026-12-27T09:05:00Z');

    const approveBtn = document.body.querySelector<HTMLButtonElement>('[data-testid="approval-confirm-btn"]');
    expect(approveBtn).not.toBeNull();
    expect(approveBtn?.disabled).toBe(true);

    // Checking fingerprint verification enables Approve
    const verifyCheckbox = document.body.querySelector<HTMLInputElement>('[data-testid="approval-verify-checkbox"] input');
    expect(verifyCheckbox).not.toBeNull();
    verifyCheckbox!.click();
    await flushPromises();
    expect(approveBtn?.disabled).toBe(false);

    // Advance time past expiresAtUtc -> automatically disables Approve and marks expired
    vi.advanceTimersByTime(15_000);
    await flushPromises();
    expect(approveBtn?.disabled).toBe(true);
    expect(document.body.querySelector('[data-testid="approval-expired-notice"]')).not.toBeNull();

    // Rewind to before expiry to test actual Approve submission
    vi.setSystemTime(new Date('2026-12-27T09:04:55Z'));
    vi.advanceTimersByTime(1_000);
    await flushPromises();
    expect(approveBtn?.disabled).toBe(false);

    approveBtn!.click();
    await flushPromises();

    const [approveUrl, approveInit] = fetchMock.mock.calls[2];
    expect(approveUrl).toBe('/api/approvals/RQ-9001/approve');
    expect(approveInit?.method).toBe('POST');
    expect(approveInit?.body).toBe('{}');
    expect(new Headers(approveInit?.headers).get('X-CSRF-Token')).toBe('csrf-ap1');
    expect(wrapper.find('[data-testid="metric-pending"]').text()).toContain('0');

    wrapper.unmount();
  });

  it('claims and releases sessions and handles 409 conflict cleanly by surfacing error and refreshing', async () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date('2026-12-27T09:00:00Z'));

    const initial = makeDashboard();
    const afterClaim = makeDashboard({
      sessions: initial.sessions.map((s) =>
        s.sessionId === 'S-1' ? { ...s, owner: 'alex.lead' } : s
      )
    });

    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(
        jsonResponse({
          username: 'alex.lead',
          role: 'lead',
          layout: 'table',
          csrfToken: 'csrf-cr1'
        } satisfies UserProfile)
      )
      .mockResolvedValueOnce(jsonResponse(initial))
      // Claim S-1 -> 204
      .mockResolvedValueOnce(emptyResponse(204))
      .mockResolvedValueOnce(jsonResponse(afterClaim))
      // Release S-2 -> 409 conflict
      .mockResolvedValueOnce(emptyResponse(409))
      .mockResolvedValueOnce(jsonResponse(afterClaim));

    const wrapper = mount(App, {
      props: { apiClient: createApiClient(fetchMock) }
    });
    await flushPromises();

    await wrapper.find('[data-testid="claim-session-S-1"]').trigger('click');
    await flushPromises();

    expect(fetchMock.mock.calls[2][0]).toBe('/api/sessions/S-1/claim');
    expect(wrapper.find('[data-testid="metric-mine"]').text()).toContain('2');

    await wrapper.find('[data-testid="release-session-S-2"]').trigger('click');
    await flushPromises();

    expect(fetchMock.mock.calls[4][0]).toBe('/api/sessions/S-2/release');
    expect(wrapper.find('[data-testid="action-error"]').exists()).toBe(true);
    // Dashboard was refreshed after 409
    expect(fetchMock.mock.calls[5][0]).toBe('/api/dashboard');
  });

  it('renders read-only authorization state for viewer role and error state when dashboard fails', async () => {
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(
        jsonResponse({
          username: 'sam.viewer',
          role: 'viewer',
          layout: 'table',
          csrfToken: 'csrf-v1'
        } satisfies UserProfile)
      )
      .mockResolvedValueOnce(jsonResponse(makeDashboard()))
      .mockRejectedValueOnce(new TypeError('Network offline'));

    const wrapper = mount(App, {
      props: { apiClient: createApiClient(fetchMock) }
    });
    await flushPromises();

    // Viewer cannot click claim/release/review actions
    expect(wrapper.find('[data-testid="claim-session-S-1"]').exists()).toBe(false);
    expect(wrapper.find('[data-testid="review-approval-RQ-9001"]').exists()).toBe(false);
    expect(wrapper.find('[data-testid="viewer-readonly-notice"]').exists()).toBe(true);

    // Refresh fails -> shows dashboard error banner with retry
    await wrapper.find('[data-testid="refresh-dashboard-btn"]').trigger('click');
    await flushPromises();
    expect(wrapper.find('[data-testid="dashboard-error"]').exists()).toBe(true);
  });
});
