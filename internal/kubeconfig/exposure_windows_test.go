//go:build windows

package kubeconfig

import (
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// A new file in the user's temp directory inherits the profile's access list
// (the user, SYSTEM, Administrators), so nobody else can access it.
func TestExposureOfPrivateFile(t *testing.T) {
	p := writeFile(t, t.TempDir(), "config", "x")
	got, err := exposure(p, 0)
	if err != nil || got != "" {
		t.Fatalf("exposure = %q, %v; want none", got, err)
	}
}

func TestExposureReportsEveryoneRead(t *testing.T) {
	p := writeFile(t, t.TempDir(), "config", "x")
	grant(t, p, windows.WinWorldSid, windows.GENERIC_READ)

	got, err := exposure(p, 0)
	if err != nil || !strings.Contains(got, "Everyone (S-1-1-0)") {
		t.Fatalf("exposure = %q, %v; want it to name Everyone", got, err)
	}
}

func TestExposureReportsUsersWrite(t *testing.T) {
	p := writeFile(t, t.TempDir(), "config", "x")
	grant(t, p, windows.WinBuiltinUsersSid, windows.GENERIC_WRITE)

	got, err := exposure(p, 0)
	if err != nil || !strings.Contains(got, "Users (S-1-5-32-545)") {
		t.Fatalf("exposure = %q, %v; want it to name Users", got, err)
	}
}

// A right that reveals nothing (reading attributes) is not exposure.
func TestExposureIgnoresNonDataRights(t *testing.T) {
	p := writeFile(t, t.TempDir(), "config", "x")
	grant(t, p, windows.WinWorldSid, windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE)

	got, err := exposure(p, 0)
	if err != nil || got != "" {
		t.Fatalf("exposure = %q, %v; want none", got, err)
	}
}

// A null DACL grants everyone full access.
func TestExposureReportsNullDACL(t *testing.T) {
	p := writeFile(t, t.TempDir(), "config", "x")
	if err := windows.SetNamedSecurityInfo(p, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, nil, nil); err != nil {
		t.Fatal(err)
	}

	got, err := exposure(p, 0)
	if err != nil || !strings.Contains(got, "everyone") {
		t.Fatalf("exposure = %q, %v; want everyone", got, err)
	}
}

func TestLoadRecordsACLExposure(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "token", "x")
	grant(t, filepath.Join(dir, "token"), windows.WinAuthenticatedUserSid, windows.GENERIC_READ)
	p := writeFile(t, dir, "config", "users:\n- name: u\n  user:\n    tokenFile: token\n")

	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Exposure != (Exposure{}) {
		t.Errorf("config exposure = %+v, want none", cfg.Exposure)
	}
	if got := cfg.Users[0].User.TokenFileExposure; !strings.Contains(got.Who, "Authenticated Users") {
		t.Errorf("token exposure = %+v, want Authenticated Users", got)
	}
}

// grant adds an allow entry for a well-known group to a file's access list.
func grant(t *testing.T, path string, group windows.WELL_KNOWN_SID_TYPE, mask windows.ACCESS_MASK) {
	t.Helper()
	sid, err := windows.CreateWellKnownSid(group)
	if err != nil {
		t.Fatal(err)
	}
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	old, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	acl, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{{
		AccessPermissions: mask,
		AccessMode:        windows.GRANT_ACCESS,
		Trustee: windows.TRUSTEE{
			TrusteeForm:  windows.TRUSTEE_IS_SID,
			TrusteeType:  windows.TRUSTEE_IS_WELL_KNOWN_GROUP,
			TrusteeValue: windows.TrusteeValueFromSID(sid),
		},
	}}, old)
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION, nil, nil, acl, nil); err != nil {
		t.Fatal(err)
	}
}
