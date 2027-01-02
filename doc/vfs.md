# Files and mounts

An inode names an object in a filesystem. Its operations return kernel
errors. Anonymous descriptors only need a metadata record. A pipe endpoint,
terminal session or event counter lives in the open description. Dup and
fork share that description, including its offset and directory snapshot.

Path lookup runs with the caller's process locked. Lookup, directory
iteration, link targets, metadata and namespace changes must never lock a
process. Check access before following a link. A link supplies either a
path or an open object: its inode, the name it was opened by and the mount
it was reached through. Only paths go back through the component parser.

Following such a link leads to the object itself, so deleted files and files
without a name can be opened again. The result is a new open description
with its own offset and access mode, and the permissions of the inode are
checked as in any other open. The mount contributes its present flags if the
caller's namespace still has it, and otherwise those from the first open. In
a private tree a directory is looked up by its name once more, because that
decides which mounts lie below it, and the result must be the same inode.

Each mount namespace publishes its tree through RCU. A walk sees one
version from start to end and takes no lock. Changes copy the list of
mounts, and a change that fails publishes nothing. A new namespace starts
with a copy of its creator's tree. The walker crosses mounts at canonical
component boundaries and handles `..` in the visible tree. Handles that end
up in a read-only mount are wrapped once at the end of the walk.

The boot namespace can mount and unmount like any other, except that its
root stays in place, so `pivot_root` needs a new namespace. Its walks start
at the inode of an open directory rather than at the root. That works as
long as the directory is not hidden by a later mount or moved.

A mount remembers the user namespace that made it. Flags it had when a less
privileged namespace copied it cannot be cleared there, and such a copy can
only be covered, not removed.

Creation supplies the mode, owner and any symlink target before publication.
Namespace edits are serialized separately from attribute changes. Each
filesystem checks permissions against the current owner and mode under the
inode lock, then applies only the requested fields. A change of file owner
clears the set-ID bits in that critical section. Live updates take the later
of the existing and requested ctime. APFS logs complete attributes before
installing them. A create and its initial owner use the existing records in
one batch. Advisory read timestamps and unlinked files need no redo record.

Open runs with a snapshot of the opener's credentials after dropping the
process lock. The open description selects ordinary I/O, a control file or
a typed endpoint. Ordinary I/O goes straight to the inode through the shared
page helpers. Direct I/O is an input to the same operation. Both sync calls
use the same persistence barrier. Control files may acquire process locks
while rendering at offset zero or executing commands, so those operations
run outside the file cursor lock. Streams use their own wait queues and
the existing pollers. Sampling readiness never waits.

File data in tmpfs lives in page frames, outside the kernel heap. Shared
mappings map the frames of the file itself, so reads, writes and mappings
need no copies or write-back. `memfd_create` makes such a file in an instance
without a root directory. Seals are kept with the contents and checked under
the same lock as writes and size changes. The file counts the shared mappings
that are or can become writable, and the write seal is refused while there
are any. Holes take no memory until they are written
or mapped. A frame that is still mapped when the file shrinks is cleared
and stays with the file. Each instance has its own limits on bytes and
inodes, by default half of the memory. All instances together cannot use
more than that either.

devtmpfs is a single tmpfs instance with the nodes of the drivers. A device
node in any tmpfs finds its driver by number. Every devpts instance numbers
its terminals separately and has its own `ptmx`.

Directory entries carry the name, inode number and type. The shared offset
indexes the next entry. Seeking to the beginning replaces the snapshot for
all duplicates, including when the offset is already zero.
