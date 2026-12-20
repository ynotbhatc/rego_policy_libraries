package stig.rhel_9.unreadable_entries_test

import data.stig.rhel_9.configuration_management as cm
import rego.v1

# a list entry that cannot be read fails the control: it is never dropped and the rest judged (no NFS entry left,
# so "Not Applicable"; or only the readable NFS entries checked)
test_fstab_entry_without_a_readable_type_is_not_not_applicable if {
	inp := {"fstab": [{"mount_point": "/srv", "fs_type": null, "options": "rw"}]}
	cm.status_rhel_09_231065 == "Open" with input as inp
}

test_fstab_unreadable_entry_next_to_a_good_nfs_entry_fails if {
	inp := {"fstab": [{"mount_point": "/srv", "fs_type": "nfs", "options": "rw,nodev"}, {"mount_point": "/x", "fs_type": true, "options": "rw"}]}
	cm.status_rhel_09_231065 == "Open" with input as inp
}

test_fstab_readable_without_nfs_is_not_applicable if {
	inp := {"fstab": [{"mount_point": "/", "fs_type": "xfs", "options": "defaults"}]}
	cm.status_rhel_09_231065 == "Not_Applicable" with input as inp
}
