import { CONTAINER_SEPARATOR, containerPathParts } from '@/utils/containerPath';
import React from 'react';

/**
 * A file path with each container boundary ("!/": the file was extracted from the archive before it) marked, so
 * C:/collect.zip!/Users/a.txt reads as "C:/collect.zip, then Users/a.txt inside it". The text stays the path as is
 * (copying it copies the real path).
 * @param {{path: string | null | undefined}} props
 */
const ContainerPath = ({ path }) => {
  if (!path) return null;
  const parts = containerPathParts(path);
  if (parts.length === 1) return <>{path}</>;
  return (
    <>
      {parts.map((part, index) => (
        <React.Fragment key={parts.slice(0, index + 1).join(CONTAINER_SEPARATOR)}>
          {index > 0 && (
            <span
              className="font-semibold text-amber-600 dark:text-amber-400"
              title="Container boundary: what follows is inside the archive or disk image before it"
            >
              {CONTAINER_SEPARATOR}
            </span>
          )}
          {part}
        </React.Fragment>
      ))}
    </>
  );
};

export default ContainerPath;
