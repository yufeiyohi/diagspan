<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue';
import { ElAlert, ElButton, ElCheckbox, ElDialog } from 'element-plus';
import IconSvg from './IconSvg.vue';
import type { I18nInstance, MessageKey } from '../i18n/messages';
import type { DeviceGroup, PendingApproval } from '../types/api';
import {
  formatCountdown,
  formatFingerprint,
  formatUtcIso,
  getRemainingSeconds
} from '../utils/format';

const props = defineProps<{
  request: PendingApproval | null;
  i18n: I18nInstance;
  submitting: boolean;
  routingSubmitting: boolean;
  errorKey: MessageKey | null;
  isAdmin: boolean;
  groups: DeviceGroup[];
  resolveGroupName: (id: string | null | undefined) => string | null;
}>();

const emit = defineEmits<{
  (e: 'close'): void;
  (e: 'approve', requestId: string): void;
  (e: 'reject', requestId: string): void;
  (e: 'route', payload: { requestId: string; groupId: string | null }): void;
}>();

const verified = ref(false);
const selectedRouteGroupId = ref('');
const nowMs = ref(Date.now());
let timerId: ReturnType<typeof setInterval> | null = null;

function stopTimer() {
  if (timerId !== null) {
    clearInterval(timerId);
    timerId = null;
  }
}

watch(
  () => props.request?.requestId,
  (nextId) => {
    verified.value = false;
    stopTimer();
    if (nextId) {
      selectedRouteGroupId.value = props.request?.groupId ?? '';
      nowMs.value = Date.now();
      timerId = setInterval(() => {
        nowMs.value = Date.now();
      }, 1000);
    } else {
      selectedRouteGroupId.value = '';
    }
  },
  { immediate: true }
);

watch(
  () => props.request?.groupId,
  (nextGroupId) => {
    if (props.request) {
      selectedRouteGroupId.value = nextGroupId ?? '';
    }
  }
);

onBeforeUnmount(() => {
  stopTimer();
});

const busy = computed(() => props.submitting || props.routingSubmitting);

const visible = computed({
  get: () => props.request !== null,
  set: (val: boolean) => {
    if (!val && !busy.value) {
      emit('close');
    }
  }
});

const remainingSeconds = computed(() =>
  props.request ? getRemainingSeconds(props.request.expiresAtUtc, nowMs.value) : 0
);

const isExpired = computed(() => remainingSeconds.value <= 0);

const canApprove = computed(
  () => Boolean(props.request) && verified.value && !isExpired.value && !busy.value
);

const currentGroupLabel = computed(() =>
  props.resolveGroupName(props.request?.groupId) ?? props.i18n.t('unassignedLabel')
);

const suggestedGroupLabel = computed(() =>
  props.request?.suggestedGroupId
    ? props.resolveGroupName(props.request.suggestedGroupId)
    : null
);

const showApplySuggestion = computed(
  () =>
    props.isAdmin &&
    Boolean(props.request?.suggestedGroupId) &&
    props.request?.suggestedGroupId !== (props.request?.groupId ?? null)
);

function handleApprove() {
  if (props.request && canApprove.value) {
    emit('approve', props.request.requestId);
  }
}

function handleReject() {
  if (props.request && !busy.value) {
    emit('reject', props.request.requestId);
  }
}

function handleSaveRoute() {
  if (props.request && props.isAdmin && !busy.value) {
    emit('route', {
      requestId: props.request.requestId,
      groupId: selectedRouteGroupId.value || null
    });
  }
}

function handleApplySuggestion() {
  if (props.request && props.isAdmin && props.request.suggestedGroupId && !busy.value) {
    emit('route', {
      requestId: props.request.requestId,
      groupId: props.request.suggestedGroupId
    });
  }
}
</script>

<template>
  <ElDialog
    v-model="visible"
    :title="i18n.t('approvalDialogTitle')"
    width="560px"
    destroy-on-close
    append-to-body
    :close-on-click-modal="!busy"
    :close-on-press-escape="!busy"
  >
    <div v-if="request" class="formgrid" data-testid="approval-dialog">
      <div class="between wrap">
        <strong class="mono">{{ request.requestId }}</strong>
        <span class="chip" :class="isExpired ? 'fail' : 'warn'" data-testid="approval-countdown">
          <IconSvg name="clock" :size="14" />
          {{ isExpired ? i18n.t('expiredBadge') : formatCountdown(remainingSeconds) }}
        </span>
      </div>

      <div class="facts">
        <div class="fact">
          <small>{{ i18n.t('sourceAddressLabel') }}</small>
          <span class="mono">{{ request.remoteAddress }}</span>
        </div>
        <div class="fact">
          <small>{{ i18n.t('clientVersionLabel') }}</small>
          <span class="mono">{{ request.clientVersion }}</span>
        </div>
        <div class="fact">
          <small>{{ i18n.t('expiresUtcLabel') }}</small>
          <span class="mono">{{ formatUtcIso(request.expiresAtUtc) }}</span>
        </div>
        <div class="fact">
          <small>{{ i18n.t('approvalCurrentGroupLabel') }}</small>
          <span
            class="chip"
            :class="request.groupId ? 'info' : 'warn'"
            data-testid="approval-current-group"
          >
            {{ currentGroupLabel }}
          </span>
        </div>
      </div>

      <div v-if="suggestedGroupLabel" class="between wrap route-suggestion-row">
        <div>
          <small>{{ i18n.t('approvalSuggestedGroupLabel') }}</small>
          <span class="chip sand" data-testid="approval-suggested-group">
            {{ suggestedGroupLabel }}
          </span>
        </div>
        <button
          v-if="showApplySuggestion"
          type="button"
          class="ds-btn sm"
          :disabled="busy"
          data-testid="approval-apply-suggestion-btn"
          @click="handleApplySuggestion"
        >
          {{ i18n.t('approvalApplySuggestionAction') }}
        </button>
      </div>

      <div v-if="isAdmin" class="route-box">
        <div class="label">
          <span>{{ i18n.t('approvalRouteSectionLabel') }}</span>
          <div class="row wrap" style="gap: 8px">
            <select
              v-model="selectedRouteGroupId"
              class="ds-select grow"
              :disabled="busy"
              :aria-label="i18n.t('approvalRouteTargetLabel')"
              data-testid="approval-route-select"
            >
              <option value="">{{ i18n.t('unassignedLabel') }}</option>
              <option v-for="grp in groups" :key="grp.id" :value="grp.id">
                {{ grp.name }}
              </option>
            </select>
            <button
              type="button"
              class="ds-btn sm"
              :disabled="busy"
              data-testid="approval-route-save-btn"
              @click="handleSaveRoute"
            >
              {{ i18n.t('approvalRouteSaveAction') }}
            </button>
          </div>
          <small>{{ i18n.t('approvalRouteHint') }}</small>
        </div>
      </div>

      <div>
        <small>{{ i18n.t('fingerprintLabel') }}</small>
        <div class="mono readout" data-testid="approval-fingerprint">
          {{ formatFingerprint(request.fingerprint) }}
        </div>
      </div>

      <div class="note">
        <IconSvg name="shield" :size="16" />
        <span>{{ i18n.t('approvalWarning') }}</span>
      </div>

      <ElAlert
        v-if="isExpired"
        type="warning"
        :title="i18n.t('approvalExpiredNotice')"
        show-icon
        :closable="false"
        data-testid="approval-expired-notice"
      />

      <ElAlert
        v-if="errorKey"
        type="error"
        :title="i18n.t(errorKey)"
        show-icon
        :closable="false"
        role="alert"
        data-testid="approval-dialog-error"
      />

      <ElCheckbox
        v-model="verified"
        :disabled="busy"
        data-testid="approval-verify-checkbox"
      >
        {{ i18n.t('verifyFingerprintCheckbox') }}
      </ElCheckbox>
    </div>

    <template #footer>
      <div class="dialog-footer">
        <ElButton
          type="danger"
          plain
          :disabled="busy || !request"
          data-testid="approval-reject-btn"
          @click="handleReject"
        >
          {{ i18n.t('rejectAction') }}
        </ElButton>
        <div class="row">
          <ElButton :disabled="busy" @click="emit('close')">
            {{ i18n.t('cancelAction') }}
          </ElButton>
          <ElButton
            type="primary"
            :loading="submitting"
            :disabled="!canApprove"
            data-testid="approval-confirm-btn"
            @click="handleApprove"
          >
            {{ i18n.t('approveAction') }}
          </ElButton>
        </div>
      </div>
    </template>
  </ElDialog>
</template>
