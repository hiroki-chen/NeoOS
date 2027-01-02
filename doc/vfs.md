# Files and mounts

An inode names an object in a filesystem. Its operations return kernel
errors. Anonymous descriptors only need a metadata record. A pipe endpoint,
terminal session or event counter lives in the open description. Dup and
fork share that description, including its offset and directory snapshot.

Path lookup runs with the caller's process locked. Lookup, directory
iteration, link targets, metadata and namespace changes must never lock a
process. Check access before following a link. A link supplies either a
path or a pinned inode with a display name for readlink. Only paths go back
through the component parser.

The immutable boot mount tree is the template for private namespaces.
The walker crosses mounts at canonical component boundaries and handles
`..` in the visible tree. Boot lookups need no mount lock or wrapper per
component. A private namespace holds a tree read lock for the walk and
preserves read-only restrictions on the resulting handle.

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

Directory entries carry the name, inode number and type. The shared offset
indexes the next entry. Seeking to the beginning replaces the snapshot for
all duplicates, including when the offset is already zero.
