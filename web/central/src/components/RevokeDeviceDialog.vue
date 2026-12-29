<script setup lang="ts">
import { computed, ref, watch } from 'vue';
import { ElAlert, ElButton, ElCheckbox, ElDialog } from 'element-plus';
import type { I18nInstance, MessageKey } from '../i18n/messages';
import type { ManagedDevice } from '../types/api';

const props = defineProps<{
  device: ManagedDevice | null;
  i18n: I18nInstance;
  submitting: boolean;
  errorKey: MessageKey | null;
}>();

const emit = defineEmits<{
  (e: 'close'): void;
  (e: 'confirm', deviceId: string): void;
}>();

const confirmed = ref(false);

watch(
  () => props.device,
  () => {
    confirmed.value = false;
  },
  { immediate: true }
);

const visible = computed({
  get: () => props.device !== null,
  set: (val: boolean) => {
    if (!val && !props.submitting) {
      emit('close');
    }
  }
});

function handleConfirm() {
  if (props.device && confirmed.value && !props.submitting) {
    emit('confirm', props.device.deviceId);
  }
}
</script>

<template>
  <ElDialog
    v-model="visible"
    :title="i18n.t('revokeDialogTitle')"
    width="500px"
    destroy-on-close
    append-to-body
    :close-on-click-modal="!submitting"
    :close-on-press-escape="!submitting"
  >
    <div v-if="device" class="formgrid" data-testid="revoke-device-dialog">
      <div class="facts">
        <div class="fact">
          <small>{{ i18n.t('colDevice') }}</small>
          <strong>{{ device.computerName }}</strong>
        </div>
        <div class="fact">
          <small>{{ i18n.t('sourceAddressLabel') }}</small>
          <span class="mono">{{ device.lastIp }}</span>
        </div>
      </div>

      <div>
        <small>Device ID (SPKI)</small>
        <div class="mono readout">{{ device.deviceId }}</div>
      </div>

      <ElAlert
        type="warning"
        :title="i18n.t('revokeDialogWarning')"
        show-icon
        :closable="false"
        data-testid="revoke-device-warning"
      />

      <ElAlert
        v-if="errorKey"
        type="error"
        :title="i18n.t(errorKey)"
        show-icon
        :closable="false"
        role="alert"
        data-testid="revoke-device-error"
      />

      <ElCheckbox
        v-model="confirmed"
        :disabled="submitting"
        data-testid="revoke-device-checkbox"
      >
        {{ i18n.t('revokeConfirmCheckbox') }}
      </ElCheckbox>
    </div>

    <template #footer>
      <div class="row" style="justify-content: flex-end">
        <ElButton :disabled="submitting" @click="emit('close')">
          {{ i18n.t('cancelAction') }}
        </ElButton>
        <ElButton
          type="danger"
          :loading="submitting"
          :disabled="!confirmed || submitting || !device"
          data-testid="revoke-device-confirm-btn"
          @click="handleConfirm"
        >
          {{ i18n.t('revokeConfirmAction') }}
        </ElButton>
      </div>
    </template>
  </ElDialog>
</template>
