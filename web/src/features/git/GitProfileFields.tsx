import { Checkbox, Form, Input, InputNumber, Switch } from 'antd';

import { DurationInput } from '../../ds/DurationInput';
import { TagsInput } from '../../ds/TagsInput';
import { ApprovalsRequiredField } from '../roles/ApprovalsRequiredField';
import type { GitProfileFormValues } from './gitForm';

// Patterns contain commas inside braces ({api,web}), so tokens are split on whitespace only.
const PATTERN_SEPARATORS = [' ', '\n'];

const PATTERN_HELP = (
  <>
    <code className="hp-mono">*</code> matches within one path segment, <code className="hp-mono">**</code>{' '}
    across segments, <code className="hp-mono">?</code> one character and{' '}
    <code className="hp-mono">{'{a,b}'}</code> either alternative. Press Enter after each pattern.
  </>
);

/** Create/edit fields of a git access profile. */
export function GitProfileFields() {
  const write = Form.useWatch<boolean | undefined>('write');
  const lfs = Form.useWatch<boolean | undefined>('lfs_enabled');
  return (
    <>
      <Form.Item
        label="Name"
        name="alias"
        rules={[{ required: true, message: 'Enter a name' }]}
        extra="Agents see this name and can request it explicitly, e.g. acme-push."
      >
        <Input maxLength={63} />
      </Form.Item>
      <Form.Item label="Description" name="description">
        <Input maxLength={200} />
      </Form.Item>
      <Form.Item
        label="Repositories"
        name="repos"
        rules={[{ required: true, type: 'array', min: 1, message: 'Add at least one repository pattern' }]}
        extra={
          <>
            Paths without <code className="hp-mono">.git</code>, matched case-insensitively, e.g.{' '}
            <code className="hp-mono">acme/{'{api,web}'}</code> or <code className="hp-mono">acme/*</code>.{' '}
            {PATTERN_HELP}
          </>
        }
      >
        <TagsInput
          aria-label="Repositories"
          tokenSeparators={PATTERN_SEPARATORS}
          placeholder="acme/{api,web}"
        />
      </Form.Item>
      <Form.Item name="write" valuePropName="checked">
        <Checkbox>Allow pushing (otherwise clone and fetch only)</Checkbox>
      </Form.Item>
      {write ? (
        <>
          <Form.Item
            label="Branches agents may create and update"
            name="branches"
            rules={[{ required: true, type: 'array', min: 1, message: 'Add at least one branch pattern' }]}
            extra={
              <>
                Relative to <code className="hp-mono">refs/heads/</code>, e.g.{' '}
                <code className="hp-mono">agent/**</code>. Pushes to any other branch are refused before they
                reach the host.
              </>
            }
          >
            <TagsInput
              aria-label="Allowed branches"
              tokenSeparators={PATTERN_SEPARATORS}
              placeholder="agent/**"
            />
          </Form.Item>
          <Form.Item
            label="Protected branches"
            name="protected_branches"
            extra="Never created, updated or deleted, even if an allowed pattern matches them."
          >
            <TagsInput aria-label="Protected branches" tokenSeparators={PATTERN_SEPARATORS} />
          </Form.Item>
          <Form.Item
            label="Tags agents may create"
            name="tags"
            extra="Existing tags are never moved or deleted. Leave empty to refuse all tag pushes."
          >
            <TagsInput aria-label="Allowed tags" tokenSeparators={PATTERN_SEPARATORS} placeholder="v*-rc.*" />
          </Form.Item>
          <Form.Item label="Branch deletion" name="allow_delete" valuePropName="checked">
            <Switch aria-label="Allow deleting allowed branches" />
          </Form.Item>
          <Form.Item
            label="Force-push"
            name="allow_force_push"
            valuePropName="checked"
            extra="Off: HallPass checks the pushed commits and refuses any branch update it cannot prove is a fast-forward."
          >
            <Switch aria-label="Allow force-push" />
          </Form.Item>
          <Form.Item
            label="Thin push bases"
            name="thin_push_bases"
            valuePropName="checked"
            extra="Off by default. When a thin push cannot be proven from the pushed commits, HallPass fetches the missing commit delta bases from the git host with this profile (ADR-0064); needs git-read and git-write. The gateway can still turn it off for every profile."
          >
            <Switch aria-label="Allow thin push bases" />
          </Form.Item>
        </>
      ) : null}
      <Form.Item
        label="Git LFS"
        name="lfs_enabled"
        valuePropName="checked"
        extra={
          write
            ? 'Off by default. On: clone and fetch may download LFS objects and pushes may upload them. The gateway can still turn LFS off for every profile.'
            : 'Off by default. On: clone and fetch may download LFS objects. The gateway can still turn LFS off for every profile.'
        }
      >
        <Switch aria-label="Allow Git LFS" />
      </Form.Item>
      {lfs ? (
        <>
          <Form.Item
            label="Largest LFS object (MiB)"
            name="lfs_max_object_mib"
            extra="1 to 65536. Empty uses the gateway's limit; a profile can only lower it."
          >
            <InputNumber aria-label="Largest LFS object in MiB" min={1} max={65536} style={{ width: 160 }} />
          </Form.Item>
          <Form.Item
            label="LFS batches per channel"
            name="lfs_max_batches"
            extra="1 to 10000. Empty uses the gateway's limit; a profile can only lower it."
          >
            <InputNumber aria-label="LFS batches per channel" min={1} max={10000} style={{ width: 160 }} />
          </Form.Item>
        </>
      ) : null}
      <ApprovalsRequiredField />
      <Form.Item label="Default access duration" name="default_duration" rules={[{ required: true }]}>
        <DurationInput aria-label="Default duration" minSeconds={60} />
      </Form.Item>
      <Form.Item label="Maximum access duration" name="max_duration" rules={[{ required: true }]}>
        <DurationInput aria-label="Maximum duration" minSeconds={60} />
      </Form.Item>
    </>
  );
}

export type { GitProfileFormValues };
