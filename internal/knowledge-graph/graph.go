package knowledge_graph

import (
	"sync"

	"security-core/internal/logger"
)

type Node struct {
	ID   string `json:"id"`
	Type string `json:"type"` // user, device, service, vulnerability, threat
	Name string `json:"name"`
}

type Edge struct {
	From     string `json:"from"`
	To       string `json:"to"`
	Relation string `json:"relation"` // connected_to, vulnerable_to, targets
}

type Graph struct {
	mu    sync.RWMutex
	log   *logger.Logger
	nodes map[string]Node
	edges []Edge
}

func NewGraph(log *logger.Logger) *Graph {
	g := &Graph{
		log:   log.WithComponent("security-knowledge-graph"),
		nodes: make(map[string]Node),
	}
	// Seed with basic device topology
	g.AddNode(Node{ID: "dev-01", Type: "device", Name: "Primary Security Node"})
	g.AddNode(Node{ID: "srv-01", Type: "device", Name: "Web Server srv-01"})
	return g
}

func (g *Graph) AddNode(n Node) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.nodes[n.ID] = n
}

func (g *Graph) AddEdge(from string, to string, relation string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.edges = append(g.edges, Edge{From: from, To: to, Relation: relation})
}

func (g *Graph) GetGraph() ([]Node, []Edge) {
	g.mu.RLock()
	defer g.mu.RUnlock()

	nodesList := make([]Node, 0, len(g.nodes))
	for _, n := range g.nodes {
		nodesList = append(nodesList, n)
	}

	return nodesList, g.edges
}
