<script setup lang="ts">
import { computed, ref, watch } from 'vue';
import { ElAlert, ElButton, ElDialog } from 'element-plus';
import type { I18nInstance, MessageKey } from '../i18n/messages';
import type { DeviceGroup, DeviceGroupInput } from '../types/api';
import { parseMultilineEntries } from '../utils/format';

const props = defineProps<{
  open: boolean;
  editingGroup: DeviceGroup | null;
  i18n: I18nInstance;
  submitting: boolean;
  errorKey: MessageKey | null;
}>();

const emit = defineEmits<{
  (e: 'close'): void;
  (e: 'submit', payload: DeviceGroupInput): void;
}>();

const name = ref('');
const cidrsText = ref('');
const dnsText = ref('');

watch(
  () => [props.open, props.editingGroup] as const,
  ([isOpen, grp]) => {
    if (!isOpen) {
      name.value = '';
      cidrsText.value = '';
      dnsText.value = '';
      return;
    }
    name.value = grp?.name ?? '';
    cidrsText.value = grp ? grp.cidrs.join('\n') : '';
    dnsText.value = grp ? grp.adGroupDns.join('\n') : '';
  },
  { immediate: true }
);

const visible = computed({
  get: () => props.open,
  set: (val: boolean) => {
    if (!val && !props.submitting) {
      emit('close');
    }
  }
});

const canSubmit = computed(() => name.value.trim().length > 0 && !props.submitting);

function handleSubmit() {
  if (!canSubmit.value) return;
  emit('submit', {
    name: name.value.trim(),
    cidrs: parseMultilineEntries(cidrsText.value),
    adGroupDns: parseMultilineEntries(dnsText.value)
  });
}
</script>

<template>
  <ElDialog
    v-model="visible"
    :title="editingGroup ? i18n.t('groupEditTitle') : i18n.t('groupCreateTitle')"
    width="540px"
    destroy-on-close
    append-to-body
    :close-on-click-modal="!submitting"
    :close-on-press-escape="!submitting"
  >
    <form class="formgrid" data-testid="group-form-dialog" @submit.prevent="handleSubmit">
      <ElAlert
        v-if="errorKey"
        type="error"
        :title="i18n.t(errorKey)"
        show-icon
        :closable="false"
        role="alert"
        data-testid="group-form-error"
      />

      <label class="label">
        <span>{{ i18n.t('groupNameLabel') }}</span>
        <input
          v-model="name"
          class="field-input"
          type="text"
          required
          maxlength="80"
          :disabled="submitting"
          :placeholder="i18n.t('groupNamePlaceholder')"
          data-testid="group-name-input"
        />
      </label>

      <label class="label">
        <span>{{ i18n.t('groupCidrsLabel') }}</span>
        <textarea
          v-model="cidrsText"
          class="field-input mono"
          rows="3"
          :disabled="submitting"
          :placeholder="i18n.t('groupCidrsPlaceholder')"
          data-testid="group-cidrs-input"
        />
        <small>{{ i18n.t('groupCidrsHint') }}</small>
      </label>

      <label class="label">
        <span>{{ i18n.t('groupDnsLabel') }}</span>
        <textarea
          v-model="dnsText"
          class="field-input mono"
          rows="4"
          :disabled="submitting"
          :placeholder="i18n.t('groupDnsPlaceholder')"
          data-testid="group-dns-input"
        />
        <small>{{ i18n.t('groupDnsHint') }}</small>
      </label>
    </form>

    <template #footer>
      <div class="row" style="justify-content: flex-end">
        <ElButton :disabled="submitting" @click="emit('close')">
          {{ i18n.t('cancelAction') }}
        </ElButton>
        <ElButton
          type="primary"
          :loading="submitting"
          :disabled="!canSubmit"
          data-testid="group-form-submit-btn"
          @click="handleSubmit"
        >
          {{ i18n.t('groupSaveAction') }}
        </ElButton>
      </div>
    </template>
  </ElDialog>
</template>
