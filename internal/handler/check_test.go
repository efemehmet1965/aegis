package handler

import (
	"testing"

	"aegis-phishing/internal/model"
)

func TestHeuristicAnalysis(t *testing.T) {
	threat := heuristicAnalysis(&model.PreAnalysisResult{
		IsSuspicious: true,
		TotalScore:   40,
		Flags:        []string{"flag_a"},
	})
	if threat.Provider != "heuristic" || threat.Label != "generic_phishing" || threat.Category != "phishing" {
		t.Fatalf("unexpected threat analysis: %+v", threat)
	}
	if threat.Confidence != 0.4 || threat.RiskLevel != "medium" {
		t.Fatalf("unexpected confidence/risk: %+v", threat)
	}

	safe := heuristicAnalysis(&model.PreAnalysisResult{TotalScore: 5})
	if safe.Provider != "heuristic" || safe.Label != "safe" || safe.Category != "safe" {
		t.Fatalf("unexpected safe analysis: %+v", safe)
	}
	if safe.IsThreat {
		t.Fatal("safe analysis must not be a threat")
	}
}
