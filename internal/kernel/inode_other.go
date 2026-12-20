//go:build !unix

package kernel

import "os"

// inode is unknown here; rotation is detected by size only. The kernel
// layer runs on Linux, this file only keeps other builds compiling.
func inode(os.FileInfo) uint64 { return 0 }
