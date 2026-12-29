import { describe, expect, it, vi } from 'vitest';
import { flushPromises, mount } from '@vue/test-utils';
import App from '../src/App.vue';
import { createApiClient } from '../src/api/client';
import type {
  DashboardResponse,
  DeviceGroup,
  ManagedDevice,
  UserProfile
} from '../src/types/api';

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' }
  });
}

function emptyResponse(status = 204): Response {
  return new Response(null, { status });
}

const groupsFixture: DeviceGroup[] = [
  { id: 'grp-east', name: 'Site East', cidrs: ['198.51.100.0/24'], adGroupDns: [] },
  { id: 'grp-west', name: 'Site West', cidrs: ['203.0.113.0/24'], adGroupDns: [] }
];

function makeDevices(count: number): ManagedDevice[] {
  const list: ManagedDevice[] = [];
  for (let i = 1; i <= count; i += 1) {
    const padded = String(i).padStart(4, '0');
    const isOnline = i % 3 === 0;
    list.push({
      deviceId: `dev-${padded}`,
      computerName: `WS-CAP-${padded}`,
      lastIp: `198.51.100.${(i % 200) + 10}`,
      clientVersion: '0.2.0',
      lastSeenAtUtc: '2026-12-28T02:00:00Z',
      online: isOnline,
      groupId: i % 2 === 0 ? 'grp-east' : 'grp-west',
      suggestedGroupId: null,
      sessionId: isOnline ? `sess-${padded}` : null
    });
  }
  return list;
}

const emptyDashboard: DashboardResponse = {
  managedCount: 125,
  onlineCount: 41,
  pending: [],
  sessions: []
};

describe('M6 Managed Devices client-side display pagination (50 rows/page)', () => {
  it('paginates to 50 rows above the list, searches across entire authorized set, resets on filter change, and clamps on refresh shrink', async () => {
    let devicesState = makeDevices(125);

    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method ?? 'GET').toUpperCase();
      if (method === 'GET' && url === '/api/me') {
        return jsonResponse({
          username: 'admin.one',
          role: 'admin',
          layout: 'table',
          csrfToken: 'csrf-m6-paging'
        } satisfies UserProfile);
      }
      if (method === 'GET' && url === '/api/dashboard') {
        return jsonResponse(emptyDashboard);
      }
      if (method === 'GET' && url === '/api/device-groups') {
        return jsonResponse(groupsFixture);
      }
      if (method === 'GET' && url === '/api/devices') {
        return jsonResponse(devicesState);
      }
      throw new Error(`Unexpected fetch: ${method} ${url}`);
    });

    const wrapper = mount(App, {
      props: { apiClient: createApiClient(fetchMock) },
      attachTo: document.body
    });
    await flushPromises();

    await wrapper.find('[data-testid="nav-section-devices"]').trigger('click');
    await flushPromises();

    // Only 50 rows rendered on page 1 out of 125 total
    expect(wrapper.findAll('[data-testid^="device-row-"]')).toHaveLength(50);
    expect(wrapper.find('[data-testid="device-row-dev-0001"]').exists()).toBe(true);
    expect(wrapper.find('[data-testid="device-row-dev-0050"]').exists()).toBe(true);
    expect(wrapper.find('[data-testid="device-row-dev-0051"]').exists()).toBe(false);

    // Prev/next controls exist ABOVE the table and display true total + range
    const prevBtn = wrapper.find<HTMLButtonElement>('[data-testid="devices-prev-page"]');
    const nextBtn = wrapper.find<HTMLButtonElement>('[data-testid="devices-next-page"]');
    expect(prevBtn.exists()).toBe(true);
    expect(nextBtn.exists()).toBe(true);
    expect(prevBtn.element.disabled).toBe(true);
    expect(nextBtn.element.disabled).toBe(false);

    const tableEl = wrapper.find('table.ds-table').element;
    expect(
      Boolean(prevBtn.element.compareDocumentPosition(tableEl) & Node.DOCUMENT_POSITION_FOLLOWING)
    ).toBe(true);
    expect(wrapper.find('[data-testid="devices-view"]').text()).toContain('1–50');
    expect(wrapper.find('[data-testid="devices-view"]').text()).toContain('125');

    // Page 2 -> rows 51..100
    await nextBtn.trigger('click');
    await flushPromises();
    expect(wrapper.findAll('[data-testid^="device-row-"]')).toHaveLength(50);
    expect(wrapper.find('[data-testid="device-row-dev-0051"]').exists()).toBe(true);
    expect(wrapper.find('[data-testid="device-row-dev-0100"]').exists()).toBe(true);
    expect(prevBtn.element.disabled).toBe(false);
    expect(nextBtn.element.disabled).toBe(false);

    // Page 3 -> rows 101..125 (25 rows)
    await nextBtn.trigger('click');
    await flushPromises();
    expect(wrapper.findAll('[data-testid^="device-row-"]')).toHaveLength(25);
    expect(wrapper.find('[data-testid="device-row-dev-0101"]').exists()).toBe(true);
    expect(wrapper.find('[data-testid="device-row-dev-0125"]').exists()).toBe(true);
    expect(nextBtn.element.disabled).toBe(true);

    // Refresh shrinks devices from 125 to 60 -> clamps page 3 (101..125) to page 2 (51..60)
    devicesState = makeDevices(60);
    await wrapper.find('[data-testid="devices-refresh-btn"]').trigger('click');
    await flushPromises();
    expect(wrapper.findAll('[data-testid^="device-row-"]')).toHaveLength(10);
    expect(wrapper.find('[data-testid="device-row-dev-0051"]').exists()).toBe(true);
    expect(wrapper.find('[data-testid="device-row-dev-0060"]').exists()).toBe(true);
    expect(nextBtn.element.disabled).toBe(true);
    expect(prevBtn.element.disabled).toBe(false);

    // Restore 125 devices and go to page 2, then search for an item on page 3 (WS-CAP-0124)
    devicesState = makeDevices(125);
    await wrapper.find('[data-testid="devices-refresh-btn"]').trigger('click');
    await flushPromises();
    expect(wrapper.find('[data-testid="device-row-dev-0051"]').exists()).toBe(true);

    // Searching across ENTIRE authorized set resets page to 1 and finds dev-0124!
    await wrapper.find('[data-testid="devices-search"]').setValue('WS-CAP-0124');
    await flushPromises();
    expect(wrapper.findAll('[data-testid^="device-row-"]')).toHaveLength(1);
    expect(wrapper.find('[data-testid="device-row-dev-0124"]').exists()).toBe(true);
    expect(prevBtn.element.disabled).toBe(true);
    expect(nextBtn.element.disabled).toBe(true);

    // Clear filters -> back to page 1 (50 rows); navigate to page 2, then apply status filter -> resets to page 1
    await wrapper.find('[data-testid="devices-clear-filters"]').trigger('click');
    await flushPromises();
    await nextBtn.trigger('click');
    await flushPromises();
    expect(wrapper.find('[data-testid="device-row-dev-0051"]').exists()).toBe(true);

    await wrapper.find('[data-testid="devices-status-filter"]').setValue('online');
    await flushPromises();
    // 125 devices with i % 3 === 0 -> 41 online devices -> all fit on page 1 (reset from page 2!)
    expect(wrapper.findAll('[data-testid^="device-row-"]')).toHaveLength(41);
    expect(wrapper.find('[data-testid="device-row-dev-0003"]').exists()).toBe(true);
    expect(prevBtn.element.disabled).toBe(true);
    expect(nextBtn.element.disabled).toBe(true);

    wrapper.unmount();
  });

  it('preserves group drafts, save action, and inspect identity across pages', async () => {
    const devicesState = makeDevices(110);
    const savedMoves: Array<{ url: string; body: unknown }> = [];
    let inspectedSessionUrl: string | null = null;

    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = (init?.method ?? 'GET').toUpperCase();
      if (method === 'GET' && url === '/api/me') {
        return jsonResponse({
          username: 'admin.one',
          role: 'admin',
          layout: 'board',
          csrfToken: 'csrf-m6-identity'
        } satisfies UserProfile);
      }
      if (method === 'GET' && url === '/api/dashboard') {
        return jsonResponse(emptyDashboard);
      }
      if (method === 'GET' && url === '/api/device-groups') {
        return jsonResponse(groupsFixture);
      }
      if (method === 'GET' && url === '/api/devices') {
        return jsonResponse(devicesState);
      }
      if (method === 'PUT' && url.startsWith('/api/devices/')) {
        savedMoves.push({ url, body: JSON.parse(String(init?.body ?? '{}')) });
        return emptyResponse(204);
      }
      if (method === 'GET' && url.startsWith('/api/sessions/') && url.endsWith('/diagnostics')) {
        inspectedSessionUrl = url;
        return jsonResponse({
          sessionId: 'sess-0054',
          computerName: 'WS-CAP-0054',
          remoteAddress: '198.51.100.64',
          clientVersion: '0.2.0',
          connectedAtUtc: '2026-12-28T02:00:00Z',
          groupId: 'grp-east',
          owner: null,
          isOwner: false,
          generation: 1,
          canEdit: false,
          canRefresh: false,
          canCheck: false,
          scopes: ['identity'],
          probeAliases: [],
          overview: null,
          details: null,
          work: { ticket: '', notes: '', revision: 0, updatedAtUtc: null, updatedBy: null }
        });
      }
      throw new Error(`Unexpected fetch: ${method} ${url}`);
    });

    const wrapper = mount(App, {
      props: { apiClient: createApiClient(fetchMock) },
      attachTo: document.body
    });
    await flushPromises();

    await wrapper.find('[data-testid="nav-section-devices"]').trigger('click');
    await flushPromises();

    // Edit group draft on page 1 (dev-0002), switch to page 2 and back -> unsaved draft preserved!
    await wrapper.find('[data-testid="device-group-select-dev-0002"]').setValue('grp-west');
    await wrapper.find('[data-testid="devices-next-page"]').trigger('click');
    await flushPromises();
    await wrapper.find('[data-testid="devices-prev-page"]').trigger('click');
    await flushPromises();
    expect(
      wrapper.find<HTMLSelectElement>('[data-testid="device-group-select-dev-0002"]').element.value
    ).toBe('grp-west');

    // Switch back to page 2 -> modify & save dev-0052 (currently grp-east -> grp-west)
    await wrapper.find('[data-testid="devices-next-page"]').trigger('click');
    await flushPromises();
    await wrapper.find('[data-testid="device-group-select-dev-0052"]').setValue('grp-west');
    await wrapper.find('[data-testid="device-save-group-dev-0052"]').trigger('click');
    await flushPromises();
    expect(savedMoves).toEqual([
      { url: '/api/devices/dev-0052/group', body: { groupId: 'grp-west' } }
    ]);

    // Inspect online device dev-0054 (54 % 3 === 0 -> sess-0054) directly from page 2
    await wrapper.find('[data-testid="inspect-device-session-dev-0054"]').trigger('click');
    await flushPromises();
    expect(inspectedSessionUrl).toBe('/api/sessions/sess-0054/diagnostics');

    wrapper.unmount();
  });
});
