import { useState } from 'react';

/**
 * Image preview loaded from /api/files/{id}/image. The server answers an <img> with the image (an SVG included) but a
 * tab opened on the same URL ("Open image in new tab") with plain text, so a planted SVG's scripts never run in the
 * Nemesis origin. Give it `key={objectId}` so a new file starts without the previous one's error.
 * @param {{ objectId: string, alt: string, className?: string }} props
 */
const PreviewImage = ({ objectId, alt, className = '' }) => {
  const [failed, setFailed] = useState(false);
  if (failed) {
    return <p className="text-sm text-gray-600 dark:text-gray-400">No preview: the content is not a supported image.</p>;
  }
  return (
    <img
      src={`/api/files/${encodeURIComponent(objectId)}/image`}
      alt={alt}
      className={className}
      onError={() => setFailed(true)}
    />
  );
};

export default PreviewImage;
