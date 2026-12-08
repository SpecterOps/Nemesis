import { useEffect, useState } from 'react';

import { apiFetch } from '@/utils/api';

// An SVG larger than this is not previewed (it is inlined in a data: URL)
const MAX_SVG_BYTES = 5 * 1024 * 1024;

/**
 * What an <img> can show for a preview response: an object URL for a raster image, a data: URL for anything else
 * (the server answers a script's request for a non-raster file with its source as plain text; shown as SVG it either
 * renders or fails to load).
 *
 * The SVG is never given an object URL: that URL belongs to this origin, so "Open image in new tab" on it would run
 * the SVG's scripts with the user's session. A data: URL has an origin of its own and browsers refuse to open one
 * as a page.
 * @param {Response} response
 * @returns {Promise<{ src: string, revoke: boolean }>}
 */
export async function previewSource(response) {
  const type = (response.headers.get('Content-Type') || '').split(';')[0].trim().toLowerCase();
  const blob = await response.blob();
  if (type.startsWith('image/') && type !== 'image/svg+xml') {
    return { src: URL.createObjectURL(blob), revoke: true };
  }
  if (blob.size > MAX_SVG_BYTES) throw new Error('Too large to preview');
  const bytes = new Uint8Array(await blob.arrayBuffer());
  let binary = '';
  for (let i = 0; i < bytes.length; i += 0x8000) binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return { src: `data:image/svg+xml;base64,${btoa(binary)}`, revoke: false };
}

/**
 * Image preview loaded from /api/files/{id}/image as the signed-in user (an <img src> can't carry the session
 * token, so the bytes are fetched and handed to the <img>). Give it `key={objectId}` so a new file starts without
 * the previous one's image or error.
 * @param {{ objectId: string, alt: string, className?: string }} props
 */
const PreviewImage = ({ objectId, alt, className = '' }) => {
  const [src, setSrc] = useState(/** @type {string | null} */ (null));
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    const controller = new AbortController();
    /** @type {string | null} */
    let created = null;
    void (async () => {
      try {
        const response = await apiFetch(`/api/files/${encodeURIComponent(objectId)}/image`, {
          signal: controller.signal,
        });
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        const source = await previewSource(response);
        if (controller.signal.aborted) {
          if (source.revoke) URL.revokeObjectURL(source.src);
          return;
        }
        if (source.revoke) created = source.src;
        setSrc(source.src);
      } catch {
        if (!controller.signal.aborted) setFailed(true);
      }
    })();
    return () => {
      controller.abort();
      if (created) URL.revokeObjectURL(created);
    };
  }, [objectId]);

  if (failed) {
    return <p className="text-sm text-gray-600 dark:text-gray-400">No preview: the content is not a supported image.</p>;
  }
  if (!src) return null;
  return <img src={src} alt={alt} className={className} onError={() => setFailed(true)} />;
};

export default PreviewImage;
