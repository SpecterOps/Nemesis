"""A stored archive as a seekable, read-only file whose reads are ranged reads of object storage, so a batch reads
only what its members need (a ZIP's central directory and those members' data, a disk image's metadata and those
files) instead of downloading the whole archive for every batch.
"""

import io
from collections import OrderedDict
from collections.abc import Callable


class RangedFile(io.RawIOBase):
    """SIZE bytes read through FETCH(offset, length), BLOCK_BYTES-aligned blocks at a time, the last CACHED_BLOCKS
    blocks kept (parsers go back to headers and tables often). Blocking: use it on a worker thread."""

    def __init__(
        self,
        size: int,
        fetch: Callable[[int, int], bytes],
        block_bytes: int = 4 * 1024 * 1024,
        cached_blocks: int = 8,
        name: str = "<stored archive>",
    ) -> None:
        super().__init__()
        self._blocks: OrderedDict[int, bytes] = OrderedDict()  # before any raise: close() runs on collection
        if size < 0 or block_bytes < 1 or cached_blocks < 1:
            raise ValueError("size, block_bytes and cached_blocks must be positive")
        self.size = size
        self.name = name  # some parsers want one; it is never opened
        self._fetch = fetch
        self._block_bytes = block_bytes
        self._cached = cached_blocks
        self._pos = 0
        self.fetched = 0  # bytes fetched in all, for tests and logs

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def tell(self) -> int:
        return self._pos

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        if whence == io.SEEK_SET:
            pos = offset
        elif whence == io.SEEK_CUR:
            pos = self._pos + offset
        elif whence == io.SEEK_END:
            pos = self.size + offset
        else:
            raise ValueError("bad whence")
        if pos < 0:
            raise OSError("negative seek position")
        self._pos = pos
        return pos

    def _block(self, index: int) -> bytes:
        block = self._blocks.get(index)
        if block is not None:
            self._blocks.move_to_end(index)
            return block
        start = index * self._block_bytes
        block = self._fetch(start, min(self._block_bytes, self.size - start))
        self.fetched += len(block)
        self._blocks[index] = block
        if len(self._blocks) > self._cached:
            self._blocks.popitem(last=False)
        return block

    def readinto(self, buffer) -> int:
        view = memoryview(buffer).cast("B")
        want = min(len(view), max(self.size - self._pos, 0))
        done = 0
        while done < want:
            index, start = divmod(self._pos, self._block_bytes)
            block = self._block(index)
            piece = block[start : start + want - done]
            if not piece:
                break  # the object ended early: the parser reports what is missing
            view[done : done + len(piece)] = piece
            done += len(piece)
            self._pos += len(piece)
        return done

    def read(self, size: int | None = -1) -> bytes:
        if size is None or size < 0:
            size = max(self.size - self._pos, 0)
        buffer = bytearray(min(size, max(self.size - self._pos, 0)))
        n = self.readinto(buffer)
        return bytes(buffer[:n])

    def readall(self) -> bytes:
        return self.read(-1)

    def close(self) -> None:
        self._blocks.clear()
        super().close()
