package irs_1075.sections_test

import rego.v1

import data.irs_1075.main

# Issue #433: every section a requirement or an area names is a heading of Rev. 11-2021. The list is copied from the
# table of contents of https://www.irs.gov/pub/irs-pdf/p1075.pdf (read 2026-12-29), only the headings used here.
_headings := {
	"1.5",
	"1.6",
	"1.8",
	"1.8.2",
	"1.8.3",
	"1.8.4",
	"1.8.5",
	"1.9.4",
	"2.A",
	"2.A.1",
	"2.A.2",
	"2.B",
	"2.B.2",
	"2.B.3",
	"2.B.3.1",
	"2.B.3.4",
	"2.B.4",
	"2.B.7",
	"2.C",
	"2.C.1",
	"2.C.2",
	"2.C.3",
	"2.C.4",
	"2.C.5",
	"2.D",
	"2.D.2",
	"2.D.2.1",
	"2.D.3",
	"2.D.9",
	"2.E",
	"2.E.4.3",
	"2.E.6.1",
	"2.E.6.2",
	"2.E.6.4",
	"2.F",
	"2.F.1",
	"2.F.3",
	"2.F.3.1",
	"2.F.4",
	"3.0",
	"3.3.1",
	"3.3.4",
	"4.0",
	"4.1",
	"4.12",
	"4.18",
	"4.19",
	"4.3",
	"4.4",
	"4.5",
	"4.7",
	"4.8",
}

test_every_requirement_names_a_heading_of_the_publication if {
	count(main._all) == 57
	every r in main._all {
		r.section in _headings
	}
}

test_every_area_names_headings_of_the_publication if {
	r := main.compliance_report with input as {}
	count(r.safeguard_areas) == 8
	every area in r.safeguard_areas {
		every s in split(area.section, " and ") {
			s in _headings
		}
	}
}

# Section 2.C.3: "a reinvestigation is conducted within five (5) years"; the module said ten until 2026-12-29.
test_reinvestigation_is_five_years if {
	contains(data.irs_1075.restricting_access.requirements["RA-4"].title, "within five (5) years")
}
