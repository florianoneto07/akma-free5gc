package processor

import "testing"

// TS 29.571 table 5.2.2-1: the last character of a SupportedFeatures string
// holds the features 1 to 4, from its lowest bit.
func TestFeatures(t *testing.T) {
	for s, want := range map[string]bool{
		"": false, "0": false, "1": true, "2": false, "3": true, "F": true, "f": true,
		"10": false, "11": true, "x": false,
	} {
		if got := hasFeature(s, featureAkmaGpsiSupport); got != want {
			t.Errorf("hasFeature(%q, 1) = %v", s, got)
		}
	}
	if !hasFeature("10", 5) || hasFeature("1", 5) {
		t.Error("feature 5 is the lowest bit of the second character from the end")
	}
	for requested, want := range map[string]string{"": "", "0": "0", "1": "1", "2": "0", "3": "1", "20": "0"} {
		if got := negotiatedFeatures(requested); got != want {
			t.Errorf("negotiatedFeatures(%q) = %q, want %q", requested, got, want)
		}
	}
}
