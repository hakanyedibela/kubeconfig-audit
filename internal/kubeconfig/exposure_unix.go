//go:build !windows

package kubeconfig

import (
	"fmt"
	"io/fs"
)

// exposure describes access by group or others from the permission bits.
func exposure(_ string, mode fs.FileMode) (string, error) {
	if perm := mode.Perm(); perm&0o077 != 0 {
		return fmt.Sprintf("mode is %04o; group or others can access it", perm), nil
	}
	return "", nil
}
