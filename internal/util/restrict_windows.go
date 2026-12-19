//go:build windows

package util

import "golang.org/x/sys/windows"

// adminOnly is a protected ACL, so nothing is inherited from the parent
// folder: only SYSTEM and Administrators, passed on to everything created inside.
const adminOnly = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"

// RestrictDir limits dir to SYSTEM and Administrators. Windows ignores POSIX
// modes, so without this a folder under Program Files stays readable by every
// user.
func RestrictDir(dir string) error {
	sd, err := windows.SecurityDescriptorFromString(adminOnly)
	if err != nil {
		return err
	}

	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}

	return windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
}
