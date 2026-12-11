import assert from 'node:assert/strict';
import { File as NodeFile } from 'node:buffer';
import { test } from 'node:test';
import { uploadZipWithTus } from '../src/client/api.ts';

test('uploads large ZIP archives to Supabase Storage in resumable 6 MiB TUS chunks', async () => {
  const originalFetch = globalThis.fetch;
  const calls: Array<{ url: string; method: string; headers: Headers; bodySize: number }> = [];
  const progress: number[] = [];
  const totalSize = 6 * 1024 * 1024 + 17;
  const file = new NodeFile([new Uint8Array(totalSize)], 'source.zip', { type: 'application/zip' });

  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    const headers = new Headers(init?.headers);
    const method = init?.method || 'GET';
    const bodySize = init?.body instanceof Blob ? init.body.size : 0;
    calls.push({ url, method, headers, bodySize });

    if (method === 'POST') {
      assert.equal(headers.get('Tus-Resumable'), '1.0.0');
      assert.equal(headers.get('Upload-Length'), String(totalSize));
      assert.equal(headers.get('x-signature'), 'short-lived-upload-token');
      const metadata = headers.get('Upload-Metadata') || '';
      assert.match(metadata, /bucketName/);
      assert.match(metadata, /objectName/);
      return new Response(null, {
        status: 201,
        headers: { Location: 'https://storage.example.test/resumable/abc' },
      });
    }

    if (method === 'PATCH') {
      const currentOffset = Number(headers.get('Upload-Offset'));
      return new Response(null, {
        status: 204,
        headers: { 'Upload-Offset': String(currentOffset + bodySize) },
      });
    }

    throw new Error('Unexpected TUS request: ' + method + ' ' + url);
  }) as typeof fetch;

  try {
    await uploadZipWithTus(
      {
        endpoint: 'https://project.storage.supabase.co/storage/v1/upload/resumable',
        token: 'short-lived-upload-token',
        bucket: 'stp-archives',
        objectPath: 'workspace/project/file/source.zip',
      },
      file as unknown as globalThis.File,
      (value) => progress.push(value)
    );

    const patches = calls.filter((call) => call.method === 'PATCH');
    assert.equal(patches.length, 2);
    assert.equal(patches[0].bodySize, 6 * 1024 * 1024);
    assert.equal(patches[1].bodySize, 17);
    assert.equal(patches[0].headers.get('Upload-Offset'), '0');
    assert.equal(patches[1].headers.get('Upload-Offset'), String(6 * 1024 * 1024));
    assert.deepEqual(progress, [99, 99]);
  } finally {
    globalThis.fetch = originalFetch;
  }
});
