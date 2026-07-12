package agent_orchestrator

import (
	"sync"
	"time"

	"security-core/internal/logger"
)

type AgentOpinion struct {
	AgentName  string    `json:"agent_name"`
	Message    string    `json:"message"`
	Severity   string    `json:"severity"`   // low, medium, high, critical
	Confidence float64   `json:"confidence"` // 0.0 - 1.0
	Timestamp  time.Time `json:"timestamp"`
}

type TaskAssignment struct {
	ID        string    `json:"id"`
	Task      string    `json:"task"`
	Assignee  string    `json:"assignee"`
	Context   string    `json:"context"`
	Status    string    `json:"status"` // pending, active, completed
	Findings  []string  `json:"findings"`
	Timestamp time.Time `json:"timestamp"`
}

type Orchestrator struct {
	mu          sync.Mutex
	log         *logger.Logger
	opinions    map[string][]AgentOpinion // IncidentID -> Opinions
	assignments []TaskAssignment
}

func NewOrchestrator(log *logger.Logger) *Orchestrator {
	return &Orchestrator{
		log:      log.WithComponent("agent-orchestration-engine"),
		opinions: make(map[string][]AgentOpinion),
	}
}

// PostOpinion registers an agent's assessment on an incident.
func (o *Orchestrator) PostOpinion(incidentID string, op AgentOpinion) {
	o.mu.Lock()
	defer o.mu.Unlock()

	o.opinions[incidentID] = append(o.opinions[incidentID], op)
	o.log.Info("Agent posted analysis opinion to context bus", map[string]interface{}{
		"incident_id": incidentID,
		"agent":       op.AgentName,
		"severity":    op.Severity,
		"confidence":  op.Confidence,
	})
}

// GetOpinions retrieves all analysis gathered for an incident.
func (o *Orchestrator) GetOpinions(incidentID string) []AgentOpinion {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.opinions[incidentID]
}

// AssignTask creates a new work assignment.
func (o *Orchestrator) AssignTask(task string, assignee string, context string) TaskAssignment {
	o.mu.Lock()
	defer o.mu.Unlock()

	ta := TaskAssignment{
		ID:        time.Now().Format("task-20060102150405"),
		Task:      task,
		Assignee:  assignee,
		Context:   context,
		Status:    "active",
		Timestamp: time.Now(),
	}
	o.assignments = append(o.assignments, ta)
	o.log.Info("Dispatched collaborative task assignment to agent", map[string]interface{}{
		"task_id":  ta.ID,
		"assignee": assignee,
		"task":     task,
	})
	return ta
}

// ConsolidateOpinions combines conflicting assessments and calculates a unified risk direction.
func (o *Orchestrator) ConsolidateOpinions(incidentID string) (string, float64, string) {
	o.mu.Lock()
	ops := o.opinions[incidentID]
	o.mu.Unlock()

	if len(ops) == 0 {
		return "medium", 0.5, "No agent opinions registered."
	}

	criticalCount := 0
	highCount := 0
	var sumConfidence float64
	var messages []string

	for _, op := range ops {
		sumConfidence += op.Confidence
		messages = append(messages, op.AgentName+": "+op.Message)
		if op.Severity == "critical" {
			criticalCount++
		} else if op.Severity == "high" {
			highCount++
		}
	}

	avgConfidence := sumConfidence / float64(len(ops))
	consolidatedSeverity := "medium"
	if criticalCount > 0 {
		consolidatedSeverity = "critical"
	} else if highCount > 0 {
		consolidatedSeverity = "high"
	}

	summary := "Consolidated Analysis:\n"
	for _, msg := range messages {
		summary += "- " + msg + "\n"
	}

	return consolidatedSeverity, avgConfidence, summary
}
