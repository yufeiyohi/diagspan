<script setup lang="ts">
import { computed, ref, watch } from 'vue';
import { ElAlert } from 'element-plus';
import IconSvg from './IconSvg.vue';
import type { I18nInstance } from '../i18n/messages';
import type { CentralStore } from '../state/useCentralStore';
import type { McpAdminUserDto, McpTokenDto } from '../types/api';
import { formatLocalTime, getMcpTokenStatus } from '../utils/format';

const props = defineProps<{
  store: CentralStore;
  i18n: I18nInstance;
}>();

const emit = defineEmits<{
  (e: 'revoke', token: McpTokenDto): void;
}>();

const enabledDraft = ref(false);
const rpmDraft = ref('60');
const settingsValidationError = ref(false);

const overview = computed(() => props.store.mcpAdmin.value);

watch(
  () => overview.value,
  (next) => {
    if (!next) return;
    enabledDraft.value = next.enabled;
    rpmDraft.value = String(next.requestsPerMinute);
    settingsValidationError.value = false;
  },
  { immediate: true }
);

const parsedRpm = computed(() => {
  const num = Number(rpmDraft.value);
  return Number.isInteger(num) ? num : NaN;
});

const isSettingsValid = computed(
  () => Number.isInteger(parsedRpm.value) && parsedRpm.value >= 1 && parsedRpm.value <= 600
);

const isSettingsBusy = computed(() => Boolean(props.store.inFlightActions.value['admin-mcp:settings']));

async function handleSaveSettings() {
  if (!isSettingsValid.value || isSettingsBusy.value) {
    settingsValidationError.value = !isSettingsValid.value;
    return;
  }
  settingsValidationError.value = false;
  await props.store.updateAdminMcpSettings({
    enabled: enabledDraft.value,
    requestsPerMinute: parsedRpm.value
  });
}

function isUserBusy(userId: string): boolean {
  return Boolean(props.store.inFlightActions.value[`admin-mcp:user:${userId}`]);
}

function isTokenBusy(tokenId: string): boolean {
  return Boolean(props.store.inFlightActions.value[`admin-mcp:revoke:${tokenId}`]);
}

async function toggleUserEnabled(userRow: McpAdminUserDto, event: Event) {
  const input = event.target as HTMLInputElement;
  const nextChecked = input.checked;
  const result = await props.store.updateAdminMcpUser(userRow.userId, {
    enabled: nextChecked,
    allowHistory: userRow.allowHistory
  });
  if (!result.ok) {
    const current = props.store.mcpAdmin.value?.users.find((u) => u.userId === userRow.userId);
    input.checked = current ? current.enabled : userRow.enabled;
  }
}

async function toggleUserHistory(userRow: McpAdminUserDto, event: Event) {
  const input = event.target as HTMLInputElement;
  const nextChecked = input.checked;
  const result = await props.store.updateAdminMcpUser(userRow.userId, {
    enabled: userRow.enabled,
    allowHistory: nextChecked
  });
  if (!result.ok) {
    const current = props.store.mcpAdmin.value?.users.find((u) => u.userId === userRow.userId);
    input.checked = current ? current.allowHistory : userRow.allowHistory;
  }
}

function tokenStatus(token: McpTokenDto): 'active' | 'expired' | 'revoked' {
  return getMcpTokenStatus(token);
}

function tokenStatusLabel(status: 'active' | 'expired' | 'revoked'): string {
  if (status === 'revoked') return props.i18n.t('mcpStatusRevoked');
  if (status === 'expired') return props.i18n.t('mcpStatusExpired');
  return props.i18n.t('mcpStatusActive');
}

function tokenStatusClass(status: 'active' | 'expired' | 'revoked'): string {
  if (status === 'active') return 'ok';
  if (status === 'expired') return 'warn';
  return 'fail';
}
</script>

<template>
  <section class="stack" data-testid="admin-mcp-view">
    <ElAlert
      v-if="store.mcpAdminErrorKey.value"
      type="error"
      :title="i18n.t(store.mcpAdminErrorKey.value)"
      show-icon
      :closable="false"
      role="alert"
      data-testid="admin-mcp-error"
    >
      <template #default>
        <button
          type="button"
          class="ds-btn sm"
          style="margin-top: 8px"
          @click="store.refreshAdminMcp()"
        >
          {{ i18n.t('retry') }}
        </button>
      </template>
    </ElAlert>

    <div v-if="store.mcpAdminLoading.value && !store.mcpAdminLoaded.value" class="box empty-state">
      <span>{{ i18n.t('loadingData') }}</span>
    </div>

    <template v-else-if="overview">
      <!-- Global MCP Settings -->
      <section class="box pad stack" style="gap: 14px">
        <div class="between wrap">
          <div>
            <h2>{{ i18n.t('adminMcpSettingsHeading') }}</h2>
            <small>{{ i18n.t('adminMcpSub') }}</small>
          </div>
          <button
            type="button"
            class="ds-btn sm"
            :disabled="store.mcpAdminLoading.value"
            data-testid="admin-mcp-refresh-btn"
            @click="store.refreshAdminMcp()"
          >
            <IconSvg name="refresh" :size="14" />
            <span>{{ store.mcpAdminLoading.value ? i18n.t('refreshing') : i18n.t('refresh') }}</span>
          </button>
        </div>

        <ElAlert
          v-if="settingsValidationError"
          type="warning"
          :title="i18n.t('adminMcpRpmValidationError')"
          show-icon
          :closable="false"
        />

        <div class="admin-mcp-settings-grid">
          <label class="row" style="cursor: pointer">
            <input
              v-model="enabledDraft"
              type="checkbox"
              :disabled="isSettingsBusy"
              data-testid="admin-mcp-enabled-toggle"
            />
            <span>{{ i18n.t('adminMcpEnabledLabel') }}</span>
          </label>

          <label class="label">
            <span>{{ i18n.t('adminMcpRpmLabel') }}</span>
            <input
              v-model="rpmDraft"
              class="field-input"
              type="number"
              min="1"
              max="600"
              step="1"
              :disabled="isSettingsBusy"
              data-testid="admin-mcp-rpm-input"
            />
          </label>

          <div>
            <button
              type="button"
              class="ds-btn primary sm"
              :disabled="isSettingsBusy || !isSettingsValid"
              data-testid="admin-mcp-settings-save-btn"
              @click="handleSaveSettings"
            >
              {{ i18n.t('adminMcpSaveSettingsBtn') }}
            </button>
          </div>
        </div>
      </section>

      <!-- Per-user permissions -->
      <section class="box">
        <div class="head">
          <div>
            <h2>{{ i18n.t('adminMcpUsersHeading') }}</h2>
            <small>{{ i18n.t('adminMcpHistoryGrantHint') }}</small>
          </div>
          <span class="chip info">{{ overview.users.length }}</span>
        </div>

        <div v-if="overview.users.length > 0" class="table-scroll no-mobile-scroll">
          <table class="ds-table responsive-cards">
            <thead>
              <tr>
                <th>{{ i18n.t('mcpColUser') }}</th>
                <th>{{ i18n.t('adminMcpColProvider') }}</th>
                <th>{{ i18n.t('adminMcpColUserEnabled') }}</th>
                <th>{{ i18n.t('adminMcpColAllowHistory') }}</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="u in overview.users" :key="u.userId" :data-testid="`admin-mcp-user-row-${u.userId}`">
                <td class="cell-primary">
                  <strong>{{ u.username }}</strong>
                  <small class="mono">{{ u.userId }}</small>
                </td>
                <td class="mono" :data-label="i18n.t('adminMcpColProvider')">{{ u.provider }}</td>
                <td :data-label="i18n.t('adminMcpColUserEnabled')">
                  <input
                    type="checkbox"
                    :checked="u.enabled"
                    :disabled="isUserBusy(u.userId)"
                    :aria-label="`${i18n.t('adminMcpColUserEnabled')} ${u.username}`"
                    :data-testid="`admin-mcp-user-enabled-${u.userId}`"
                    @change="toggleUserEnabled(u, $event)"
                  />
                </td>
                <td :data-label="i18n.t('adminMcpColAllowHistory')">
                  <input
                    type="checkbox"
                    :checked="u.allowHistory"
                    :disabled="isUserBusy(u.userId)"
                    :aria-label="`${i18n.t('adminMcpColAllowHistory')} ${u.username}`"
                    :data-testid="`admin-mcp-user-history-${u.userId}`"
                    @change="toggleUserHistory(u, $event)"
                  />
                </td>
              </tr>
            </tbody>
          </table>
        </div>
        <div v-else class="empty-state">
          <span>{{ i18n.t('adminMcpNoUsers') }}</span>
        </div>
      </section>

      <!-- All issued tokens -->
      <section class="box">
        <div class="head">
          <h2>{{ i18n.t('adminMcpTokensHeading') }}</h2>
          <span class="chip info">{{ overview.tokens.length }}</span>
        </div>

        <div v-if="overview.tokens.length > 0" class="table-scroll no-mobile-scroll">
          <table class="ds-table responsive-cards">
            <thead>
              <tr>
                <th>{{ i18n.t('mcpColName') }}</th>
                <th>{{ i18n.t('mcpColUser') }}</th>
                <th>{{ i18n.t('mcpColScopes') }}</th>
                <th>{{ i18n.t('mcpColStatus') }}</th>
                <th>{{ i18n.t('mcpColExpires') }}</th>
                <th>{{ i18n.t('colAction') }}</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="tok in overview.tokens" :key="tok.id">
                <td class="cell-primary">
                  <strong>{{ tok.name }}</strong>
                  <small class="mono">{{ tok.id }}</small>
                </td>
                <td :data-label="i18n.t('mcpColUser')">
                  {{ tok.username }} <small class="mono">({{ tok.provider }})</small>
                </td>
                <td :data-label="i18n.t('mcpColScopes')">
                  <div class="tag-list" style="margin-top: 0">
                    <span v-for="sc in tok.scopes" :key="sc" class="chip mono">{{ sc }}</span>
                  </div>
                </td>
                <td :data-label="i18n.t('mcpColStatus')">
                  <span
                    class="chip"
                    :class="tokenStatusClass(tokenStatus(tok))"
                    :data-testid="`admin-mcp-token-status-${tok.id}`"
                  >
                    {{ tokenStatusLabel(tokenStatus(tok)) }}
                  </span>
                </td>
                <td class="mono" :data-label="i18n.t('mcpColExpires')">
                  {{ formatLocalTime(tok.expiresAtUtc, i18n.locale.value) }}
                </td>
                <td class="cell-actions" :data-label="i18n.t('colAction')">
                  <button
                    v-if="tokenStatus(tok) !== 'revoked'"
                    type="button"
                    class="ds-btn danger sm"
                    :disabled="isTokenBusy(tok.id)"
                    :data-testid="`admin-mcp-revoke-btn-${tok.id}`"
                    @click="emit('revoke', tok)"
                  >
                    {{ i18n.t('revokeAction') }}
                  </button>
                  <span v-else class="chip">{{ i18n.t('mcpStatusRevoked') }}</span>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
        <div v-else class="empty-state">
          <span>{{ i18n.t('adminMcpNoTokens') }}</span>
        </div>
      </section>

      <!-- Recent MCP calls -->
      <section class="box" data-testid="admin-mcp-calls-table">
        <div class="head">
          <h2>{{ i18n.t('adminMcpCallsHeading') }}</h2>
          <span class="chip info">{{ overview.calls.length }}</span>
        </div>

        <div v-if="overview.calls.length > 0" class="table-scroll no-mobile-scroll">
          <table class="ds-table responsive-cards">
            <thead>
              <tr>
                <th>{{ i18n.t('adminMcpColTime') }}</th>
                <th>{{ i18n.t('mcpColUser') }}</th>
                <th>{{ i18n.t('adminMcpColTokenId') }}</th>
                <th>{{ i18n.t('adminMcpColTool') }}</th>
                <th>{{ i18n.t('adminMcpColOutcome') }}</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="(call, idx) in overview.calls" :key="`${call.atUtc}-${call.tokenId}-${idx}`">
                <td class="cell-primary mono">
                  {{ formatLocalTime(call.atUtc, i18n.locale.value) }}
                </td>
                <td :data-label="i18n.t('mcpColUser')">{{ call.username }}</td>
                <td class="mono" :data-label="i18n.t('adminMcpColTokenId')">{{ call.tokenId }}</td>
                <td class="mono" :data-label="i18n.t('adminMcpColTool')">{{ call.tool }}</td>
                <td :data-label="i18n.t('adminMcpColOutcome')">
                  <span
                    class="chip mono"
                    :class="call.outcome.toLowerCase() === 'ok' ? 'ok' : 'warn'"
                  >
                    {{ call.outcome }}
                  </span>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
        <div v-else class="empty-state">
          <span>{{ i18n.t('adminMcpNoCalls') }}</span>
        </div>
      </section>
    </template>
  </section>
</template>
