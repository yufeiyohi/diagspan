<script setup lang="ts">
import { computed } from 'vue';
import { ElAlert } from 'element-plus';
import IconSvg from './IconSvg.vue';
import type { I18nInstance } from '../i18n/messages';
import type { CentralStore } from '../state/useCentralStore';
import type { McpTokenDto } from '../types/api';
import { formatLocalTime, getMcpTokenStatus } from '../utils/format';

const props = defineProps<{
  store: CentralStore;
  i18n: I18nInstance;
}>();

const emit = defineEmits<{
  (e: 'create'): void;
  (e: 'revoke', token: McpTokenDto): void;
}>();

const personal = computed(() => props.store.mcpPersonal.value);
const canIssue = computed(
  () => Boolean(personal.value?.enabled) && Boolean(personal.value?.userEnabled)
);

const disabledNoticeKey = computed(() => {
  if (!personal.value) return null;
  if (!personal.value.enabled) return 'mcpDisabledGlobalNotice' as const;
  if (!personal.value.userEnabled) return 'mcpDisabledUserNotice' as const;
  return null;
});

const clientConfigSnippet = computed(() => {
  const endpointUrl =
    typeof window !== 'undefined' && window.location?.protocol === 'https:'
      ? `${window.location.origin}/mcp`
      : 'https://diagspan.example.test/mcp';
  return JSON.stringify(
    {
      mcpServers: {
        diagspan: {
          transport: 'streamable-http',
          url: endpointUrl,
          headers: {
            Authorization: 'Bearer ${DIAGSPAN_MCP_TOKEN}'
          }
        }
      }
    },
    null,
    2
  );
});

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

function isTokenBusy(tokenId: string): boolean {
  return Boolean(props.store.inFlightActions.value[`mcp:revoke:${tokenId}`]);
}

function selectInput(event: FocusEvent) {
  const target = event.target as HTMLInputElement | null;
  target?.select();
}
</script>

<template>
  <section class="stack" data-testid="mcp-tokens-view">
    <ElAlert
      v-if="store.mcpPersonalErrorKey.value"
      type="error"
      :title="i18n.t(store.mcpPersonalErrorKey.value)"
      show-icon
      :closable="false"
      role="alert"
      data-testid="mcp-error"
    >
      <template #default>
        <button
          type="button"
          class="ds-btn sm"
          style="margin-top: 8px"
          @click="store.refreshMcpTokens()"
        >
          {{ i18n.t('retry') }}
        </button>
      </template>
    </ElAlert>

    <ElAlert
      v-if="disabledNoticeKey"
      type="warning"
      :title="i18n.t(disabledNoticeKey)"
      show-icon
      :closable="false"
      data-testid="mcp-disabled-notice"
    />

    <!-- One-time secret banner shown ONLY after successful creation -->
    <section
      v-if="store.mcpCreatedSecret.value"
      class="box pad stack mcp-secret-banner"
      data-testid="mcp-secret-banner"
    >
      <div class="between wrap">
        <div>
          <strong>{{ i18n.t('mcpSecretBannerTitle') }}</strong>
          <small>{{ store.mcpCreatedSecret.value.tokenName }}</small>
        </div>
        <button
          type="button"
          class="ds-btn sm"
          data-testid="mcp-secret-dismiss-btn"
          @click="store.dismissMcpCreatedSecret()"
        >
          {{ i18n.t('mcpSecretDismissBtn') }}
        </button>
      </div>

      <input
        class="field-input mono"
        type="text"
        readonly
        :value="store.mcpCreatedSecret.value.secret"
        :aria-label="i18n.t('mcpSecretBannerTitle')"
        data-testid="mcp-created-secret-input"
        @focus="selectInput"
      />

      <small>{{ i18n.t('mcpSecretBannerSub') }}</small>
    </section>

    <!-- Personal tokens table -->
    <section class="box">
      <div class="head">
        <div>
          <h2>{{ i18n.t('mcpTokensHeading') }}</h2>
          <small>{{ i18n.t('mcpTokensSub') }}</small>
        </div>
        <div class="row wrap">
          <span class="chip info">{{ personal?.tokens.length ?? 0 }}</span>
          <button
            type="button"
            class="ds-btn sm"
            :disabled="store.mcpPersonalLoading.value"
            data-testid="mcp-refresh-btn"
            @click="store.refreshMcpTokens()"
          >
            <IconSvg name="refresh" :size="14" />
            <span>{{ store.mcpPersonalLoading.value ? i18n.t('refreshing') : i18n.t('refresh') }}</span>
          </button>
          <button
            type="button"
            class="ds-btn primary sm"
            :disabled="!canIssue || store.mcpPersonalLoading.value"
            data-testid="mcp-create-token-btn"
            @click="emit('create')"
          >
            <IconSvg name="plus" :size="14" />
            <span>{{ i18n.t('mcpCreateTokenBtn') }}</span>
          </button>
        </div>
      </div>

      <div v-if="store.mcpPersonalLoading.value && !store.mcpPersonalLoaded.value" class="empty-state">
        <span>{{ i18n.t('loadingData') }}</span>
      </div>

      <div v-else-if="personal && personal.tokens.length > 0" class="table-scroll no-mobile-scroll">
        <table class="ds-table responsive-cards">
          <thead>
            <tr>
              <th>{{ i18n.t('mcpColName') }}</th>
              <th>{{ i18n.t('mcpColScopes') }}</th>
              <th>{{ i18n.t('mcpColStatus') }}</th>
              <th>{{ i18n.t('mcpColExpires') }}</th>
              <th>{{ i18n.t('mcpColLastUsed') }}</th>
              <th>{{ i18n.t('colAction') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="tok in personal.tokens" :key="tok.id" :data-testid="`mcp-token-row-${tok.id}`">
              <td class="cell-primary">
                <strong>{{ tok.name }}</strong>
                <small class="mono">{{ tok.id }}</small>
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
                  :data-testid="`mcp-token-status-${tok.id}`"
                >
                  {{ tokenStatusLabel(tokenStatus(tok)) }}
                </span>
              </td>
              <td class="mono" :data-label="i18n.t('mcpColExpires')">
                {{ formatLocalTime(tok.expiresAtUtc, i18n.locale.value) }}
              </td>
              <td class="mono" :data-label="i18n.t('mcpColLastUsed')">
                {{
                  tok.lastUsedAtUtc
                    ? formatLocalTime(tok.lastUsedAtUtc, i18n.locale.value)
                    : i18n.t('mcpNeverUsed')
                }}
              </td>
              <td class="cell-actions" :data-label="i18n.t('colAction')">
                <button
                  v-if="tokenStatus(tok) !== 'revoked'"
                  type="button"
                  class="ds-btn danger sm"
                  :disabled="isTokenBusy(tok.id)"
                  :data-testid="`mcp-revoke-btn-${tok.id}`"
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

      <div v-else class="empty-state" data-testid="mcp-tokens-empty">
        <IconSvg name="key" :size="24" />
        <strong>{{ i18n.t('mcpNoTokensTitle') }}</strong>
        <span class="sub">{{ i18n.t('mcpNoTokensSub') }}</span>
      </div>
    </section>

    <!-- Client config & bilingual safety guidance -->
    <section class="box pad stack" style="gap: 12px">
      <h3>{{ i18n.t('mcpGuidanceHeading') }}</h3>
      <div class="note">
        <IconSvg name="shield" :size="16" />
        <span>{{ i18n.t('mcpGuidancePoints') }}</span>
      </div>
      <div>
        <small>{{ i18n.t('mcpConfigExampleLabel') }}</small>
        <pre class="readout mono mcp-code-block" data-testid="mcp-config-example">{{ clientConfigSnippet }}</pre>
      </div>
    </section>
  </section>
</template>
