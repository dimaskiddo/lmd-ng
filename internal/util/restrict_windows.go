//go:build windows

package util

import "golang.org/x/sys/windows"

// adminOnly is a protected ACL, so nothing is inherited from the parent
// folder: only SYSTEM and Administrators, passed on to everything created inside.
const adminOnly = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"

// adminWritable is adminOnly with read access for every user, so `lmd-ng status`
// still works without elevation.
const adminWritable = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FR;;;BU)"

// RestrictDir limits dir to SYSTEM and Administrators. Windows ignores POSIX
// modes, so without this a folder under Program Files stays readable by every
// user.
func RestrictDir(dir string) error { return setDACL(dir, adminOnly) }

// RestrictDirReadable lets only SYSTEM and Administrators write dir, and every
// user read it.
func RestrictDirReadable(dir string) error { return setDACL(dir, adminWritable) }

func setDACL(dir, sddl string) error {
	sd, err := windows.SecurityDescriptorFromString(sddl)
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
