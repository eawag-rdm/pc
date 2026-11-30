package checks

import "regexp"

// publishers maps the DOI prefixes of subscription and hybrid journal
// publishers to the publisher's name. Open-access-only publishers, preprint
// servers and data repositories are left out on purpose: their PDFs may be
// republished. A map literal refuses a duplicate prefix at compile time.
var publishers = map[string]string{
	"10.1016": "Elsevier",
	"10.1006": "Elsevier", // Academic Press back files
	"10.1053": "Elsevier", // W.B. Saunders back files
	"10.1007": "Springer Nature",
	"10.1038": "Springer Nature",
	"10.1057": "Springer Nature",
	"10.1023": "Springer Nature", // Kluwer back files
	"10.1140": "Springer Nature", // EPJ
	"10.1002": "Wiley",
	"10.1111": "Wiley",
	"10.1046": "Wiley", // Blackwell back files
	"10.1034": "Wiley", // Munksgaard back files
	"10.4319": "Wiley", // ASLO
	"10.1890": "Wiley", // ESA
	"10.2134": "Wiley", // ASA, CSSA, SSSA
	"10.1029": "American Geophysical Union",
	"10.1080": "Taylor & Francis",
	"10.1081": "Taylor & Francis", // Marcel Dekker
	"10.1021": "American Chemical Society",
	"10.1039": "Royal Society of Chemistry",
	"10.1093": "Oxford University Press",
	"10.1017": "Cambridge University Press",
	"10.2166": "IWA Publishing",
	"10.3354": "Inter-Research",
	"10.1139": "Canadian Science Publishing",
	"10.1127": "Schweizerbart",
	"10.1128": "American Society for Microbiology",
	"10.1061": "American Society of Civil Engineers",
	"10.1175": "American Meteorological Society",
	"10.1177": "SAGE",
	"10.1126": "AAAS",
	"10.1073": "PNAS",
	"10.1088": "IOP Publishing",
	"10.1515": "De Gruyter",
	"10.1146": "Annual Reviews",
	"10.1098": "Royal Society",
	"10.1063": "AIP Publishing",
}

// downloads are the names publishers give an article's PDF on download,
// matched against a file's base name in any case. Each holds an identifier no
// researcher's own file carries: Elsevier's PII, Springer Nature's article
// number, the suffix of an ACS DOI. Springer's article numbers also name the
// open-access BMC and SpringerOpen papers: a name cannot tell them apart.
var downloads = []struct {
	publisher string
	name      *regexp.Regexp
}{
	{"Elsevier", regexp.MustCompile(`(?i)^1-s2\.0-S\d{7}[\dX]\d{7}[\dX]-main\.pdf$`)},
	{"Springer Nature", regexp.MustCompile(`(?i)^s\d{5}-0\d\d-\d{4,5}-[\da-z]\.pdf$`)},
	{"American Chemical Society", regexp.MustCompile(`(?i)^acs(\.[a-z]+|[a-z]+)\.\d[a-z]\d{5}\.pdf$`)},
}
