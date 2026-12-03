import { EditOutlined } from '@ant-design/icons';
import { useQueryClient } from '@tanstack/react-query';
import { Button, Card, Form, Space } from 'antd';
import { useState } from 'react';

import { api } from '../../api/client';
import { qk } from '../../api/queryKeys';
import type { Server } from '../../api/types';
import { TagsInput } from '../../ds/TagsInput';
import { FormModal } from '../servers/FormModal';

interface SettingsValues {
  lfs_hosts: string[];
}

/** Host names a git remote may use for Git LFS, or an empty list when it sets none. */
export function lfsHostsOf(server: Pick<Server, 'git'>): string[] {
  return server.git?.lfs?.hosts ?? [];
}

/** Settings of a git remote that are not part of an access profile: the Git LFS host allow-list. */
export function GitRemoteSettings({ server, canWrite }: { server: Server; canWrite: boolean }) {
  const queryClient = useQueryClient();
  const [editing, setEditing] = useState(false);
  const hosts = lfsHostsOf(server);
  return (
    <Card
      size="small"
      title="Git LFS hosts"
      extra={
        canWrite ? (
          <Button
            size="small"
            icon={<EditOutlined />}
            aria-label="Edit Git LFS hosts"
            onClick={() => {
              setEditing(true);
            }}
          >
            Edit
          </Button>
        ) : null
      }
    >
      <Space orientation="vertical" size={8}>
        <span className="hp-legend">
          Host names this git host may use in its Git LFS batch, verify and storage URLs. Needed only to
          narrow them; access profiles still opt in to Git LFS one by one.
        </span>
        {hosts.length > 0 ? (
          <Space size={4} wrap>
            {hosts.map((h) => (
              <code key={h} className="hp-mono">
                {h}
              </code>
            ))}
          </Space>
        ) : (
          <span>Any public host name (the gateway's LFS egress policy still applies).</span>
        )}
      </Space>
      <FormModal<SettingsValues>
        open={editing}
        title="Git LFS hosts"
        okText="Save hosts"
        formLabel="Git LFS hosts"
        initialValues={{ lfs_hosts: hosts }}
        onCancel={() => {
          setEditing(false);
        }}
        onSubmit={async (values) => {
          await api.call('patch', '/api/v1/servers/{id}', {
            path: { id: server.id },
            body: { version: server.version, git: { lfs: { hosts: values.lfs_hosts } } },
            ifMatch: server.version,
          });
          await Promise.all([
            queryClient.invalidateQueries({ queryKey: qk.server(server.id) }),
            queryClient.invalidateQueries({ queryKey: qk.servers }),
          ]);
          setEditing(false);
        }}
      >
        <Form.Item
          label="Allowed LFS host names"
          name="lfs_hosts"
          extra={
            <>
              Exact names or <code className="hp-mono">*.domain</code> patterns, at most 32, e.g.{' '}
              <code className="hp-mono">lfs.example.com</code>. IP addresses, ports and URLs are refused.
              Leave empty to allow any public host name.
            </>
          }
        >
          <TagsInput aria-label="Allowed LFS host names" tokenSeparators={[' ', ',']} />
        </Form.Item>
      </FormModal>
    </Card>
  );
}
