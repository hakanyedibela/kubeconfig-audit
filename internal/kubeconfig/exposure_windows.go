//go:build windows

package kubeconfig

import (
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

// dataAccess are the rights that let someone read or change a file's content,
// or grant themselves that. Reading attributes or waiting on the file is not
// exposure.
const dataAccess = 0x00000001 | // FILE_READ_DATA
	0x00000002 | // FILE_WRITE_DATA
	0x00000004 | // FILE_APPEND_DATA
	0x00040000 | // WRITE_DAC
	0x00080000 | // WRITE_OWNER
	0x10000000 | // GENERIC_ALL
	0x40000000 | // GENERIC_WRITE
	0x80000000 // GENERIC_READ

// ACE types that grant access. Types 0 and 9 put the SID right after the
// mask; the object variants (5, 11) carry GUIDs first and are not used on
// files, so they are reported rather than parsed.
const (
	accessAllowedACEType               = 0
	accessAllowedObjectACEType         = 5
	accessAllowedCallbackACEType       = 9
	accessAllowedCallbackObjectACEType = 11
)

// wellKnownNames are the groups worth naming. Other SIDs are shown as SID
// strings only: LookupAccountSid can query a domain controller, and this
// tool never makes network connections.
var wellKnownNames = []struct {
	sid  windows.WELL_KNOWN_SID_TYPE
	name string
}{
	{windows.WinWorldSid, "Everyone"},
	{windows.WinAuthenticatedUserSid, "Authenticated Users"},
	{windows.WinBuiltinUsersSid, "Users"},
	{windows.WinBuiltinGuestsSid, "Guests"},
	{windows.WinAnonymousSid, "Anonymous"},
}

// currentUser is the SID of the user running the audit: their own access to
// their files is expected even when the owner is, e.g., Administrators.
var currentUser = sync.OnceValues(func() (*windows.SID, error) {
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	return tu.User.Sid.Copy()
})

// exposure describes access by anyone other than the file's owner, the
// current user, SYSTEM and Administrators, from the file's access list (DACL).
// Deny entries are ignored, so a file can be over-reported but never
// under-reported.
func exposure(path string, _ fs.FileMode) (string, error) {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return "", &fs.PathError{Op: "GetNamedSecurityInfo", Path: path, Err: err}
	}
	dacl, _, err := sd.DACL()
	if errors.Is(err, windows.ERROR_OBJECT_NOT_FOUND) || (err == nil && dacl == nil) {
		return "has no access list, so everyone can access it", nil
	}
	if err != nil {
		return "", err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return "", err
	}
	me, err := currentUser()
	if err != nil {
		return "", err
	}

	var who []string
	for i := range uint32(dacl.AceCount) {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return "", err
		}
		if ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 {
			continue // applies to children only
		}
		switch ace.Header.AceType {
		case accessAllowedACEType, accessAllowedCallbackACEType:
		case accessAllowedObjectACEType, accessAllowedCallbackObjectACEType:
			who = append(who, fmt.Sprintf("an unrecognized access entry (type %d)", ace.Header.AceType))
			continue
		default:
			continue // deny and audit entries grant nothing
		}
		if ace.Mask&dataAccess == 0 {
			continue
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if trusted(sid, owner, me) {
			continue
		}
		if name := describeSID(sid); !slices.Contains(who, name) {
			who = append(who, name)
		}
	}
	if len(who) == 0 {
		return "", nil
	}
	return fmt.Sprintf("access list lets %s read or change it", strings.Join(who, ", ")), nil
}

func trusted(sid, owner, me *windows.SID) bool {
	return (owner != nil && sid.Equals(owner)) || sid.Equals(me) ||
		sid.IsWellKnown(windows.WinLocalSystemSid) ||
		sid.IsWellKnown(windows.WinBuiltinAdministratorsSid) ||
		sid.IsWellKnown(windows.WinCreatorOwnerRightsSid)
}

func describeSID(sid *windows.SID) string {
	for _, w := range wellKnownNames {
		if sid.IsWellKnown(w.sid) {
			return fmt.Sprintf("%s (%s)", w.name, sid.String())
		}
	}
	return sid.String()
}
