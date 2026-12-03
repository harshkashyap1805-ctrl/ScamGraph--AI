import React, { useState, useEffect, useRef, useCallback } from 'react';
import cytoscape, { Core, ElementDefinition, EventObject } from 'cytoscape';
import { graphApi } from '../api/graphApi';
import { GraphData, GraphNode, GraphEdge } from '../types/graph.types';

/**
 * FraudGraphPage — the interactive fraud relationship visualization.
 *
 * HOW CYTOSCAPE.JS WORKS:
 * Cytoscape.js is a graph visualization library.
 * It renders "nodes" (circles) and "edges" (lines between them) on an HTML canvas.
 *
 * We pass it our graph data from the Spring Boot API:
 * {
 *   nodes: [{ data: { id: "report-42", type: "incident", ... } }],
 *   edges: [{ data: { id: "edge-1", source: "report-42", target: "domain-123", ... } }]
 * }
 *
 * Node types and their visual styles:
 * - "incident" → circle, colored by risk level
 * - "domain"   → hexagon, blue
 * - "phone"    → triangle, cyan
 * - "email"    → square, purple
 * - "url"      → diamond, yellow
 *
 * Edge thickness = relationship strength (thicker = stronger connection)
 *
 * DISCLAIMER shown to users:
 * "A strong relationship score indicates likely shared infrastructure.
 * It does NOT prove same criminal actor. Human review required."
 */
const FraudGraphPage: React.FC = () => {
  const cyRef = useRef<HTMLDivElement>(null);
  const cyInstance = useRef<Core | null>(null);
  const [graphData, setGraphData] = useState<GraphData | null>(null);
  const [selectedNode, setSelectedNode] = useState<Record<string, unknown> | null>(null);
  const [nodeDetail, setNodeDetail] = useState<Record<string, unknown> | null>(null);
  const [loading, setLoading] = useState(true);
  const [minStrength, setMinStrength] = useState(30);
  const [filterType, setFilterType] = useState('ALL');
  const [clusters, setClusters] = useState<unknown[]>([]);

  // Fetch graph data from API
  const fetchGraph = useCallback(async () => {
    setLoading(true);
    try {
      const [data, clusterData] = await Promise.all([
        graphApi.getGraphData(minStrength),
        graphApi.getClusters(),
      ]);
      setGraphData(data);
      setClusters(clusterData);
    } catch (err) {
      console.error('Graph load error:', err);
    } finally {
      setLoading(false);
    }
  }, [minStrength]);

  useEffect(() => { fetchGraph(); }, [fetchGraph]);

  // Build Cytoscape.js instance when data loads
  useEffect(() => {
    if (!graphData || !cyRef.current) return;

    // Destroy previous instance if it exists
    if (cyInstance.current) {
      cyInstance.current.destroy();
    }

    // Filter nodes by type if needed
    let nodes = graphData.nodes;
    if (filterType !== 'ALL') {
      const incidentIds = new Set<string>();
      nodes.filter(n => n.data.type === filterType.toLowerCase()).forEach(n => {
        incidentIds.add(n.data.id);
      });
      // Also include incident nodes connected to these
      graphData.edges.forEach(e => {
        if (incidentIds.has(e.data.source) || incidentIds.has(e.data.target)) {
          incidentIds.add(e.data.source);
          incidentIds.add(e.data.target);
        }
      });
      nodes = filterType === 'incident'
        ? graphData.nodes.filter(n => n.data.type === 'incident')
        : graphData.nodes.filter(n => incidentIds.has(n.data.id));
    }

    const filteredEdges = graphData.edges.filter(e => {
      const nodeIds = new Set(nodes.map(n => n.data.id));
      return nodeIds.has(e.data.source) && nodeIds.has(e.data.target);
    });

    // Initialize Cytoscape
    const cy = cytoscape({
      container: cyRef.current,
      elements: [
        ...(nodes as ElementDefinition[]),
        ...(filteredEdges as ElementDefinition[]),
      ],
      style: getCytoscapeStyles(),
      layout: {
        name: 'cose',              // Force-directed layout (nodes repel each other)
        idealEdgeLength: 120,
        nodeOverlap: 20,
        refresh: 20,
        fit: true,
        padding: 30,
        randomize: false,
        animate: true,
        animationDuration: 500,
      },
      minZoom: 0.2,
      maxZoom: 3,
    });

    // Click handler — show node details
    cy.on('tap', 'node', async (event: EventObject) => {
      const node = event.target;
      const data = node.data();
      setSelectedNode(data);

      // If it's an incident node, fetch full details
      if (data.type === 'incident') {
        const id = parseInt(data.id.replace('report-', ''));
        try {
          const detail = await graphApi.getNodeDetail(id);
          setNodeDetail(detail);
        } catch {
          setNodeDetail(null);
        }
      } else {
        setNodeDetail(null);
      }
    });

    // Click on background — deselect
    cy.on('tap', (event: EventObject) => {
      if (event.target === cy) {
        setSelectedNode(null);
        setNodeDetail(null);
      }
    });

    cyInstance.current = cy;
  }, [graphData, filterType]);

  if (loading) {
    return (
      <div style={{ textAlign: 'center', paddingTop: 80, color: '#8b949e' }}>
        Loading fraud graph...
      </div>
    );
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', height: 'calc(100vh - 56px - 48px)' }}>
      <div style={{ marginBottom: 12 }}>
        <h2 style={{ color: '#cdd9e5', marginBottom: 4 }}>Fraud Relationship Graph</h2>
        <p style={{ color: '#8b949e', fontSize: 13 }}>
          Interactive visualization of connections between fraud incidents based on shared indicators.
        </p>
      </div>

      {/* Controls */}
      <div style={{ background: '#161b22', border: '1px solid #21262d', borderRadius: 8, padding: '12px 16px', marginBottom: 12, display: 'flex', gap: 16, alignItems: 'center', flexWrap: 'wrap' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          <label style={{ color: '#8b949e', fontSize: 12 }}>Min Strength:</label>
          <select
            value={minStrength}
            onChange={e => setMinStrength(Number(e.target.value))}
            style={{ background: '#0d1117', border: '1px solid #21262d', color: '#cdd9e5', borderRadius: 6, padding: '5px 10px', fontSize: 12 }}
          >
            <option value={0}>All (0+)</option>
            <option value={30}>Weak+ (30+)</option>
            <option value={50}>Moderate+ (50+)</option>
            <option value={70}>Strong only (70+)</option>
          </select>
        </div>
        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          <label style={{ color: '#8b949e', fontSize: 12 }}>Show:</label>
          {['ALL', 'incident', 'domain', 'phone', 'email'].map(t => (
            <button key={t} onClick={() => setFilterType(t)} style={{
              padding: '4px 10px', borderRadius: 4, cursor: 'pointer', fontSize: 11,
              background: filterType === t ? 'rgba(88,166,255,0.2)' : 'transparent',
              border: `1px solid ${filterType === t ? '#58a6ff' : '#21262d'}`,
              color: filterType === t ? '#58a6ff' : '#8b949e'
            }}>{t}</button>
          ))}
        </div>
        <div style={{ marginLeft: 'auto', color: '#484f58', fontSize: 11 }}>
          {graphData?.totalNodes || 0} nodes · {graphData?.totalEdges || 0} edges
        </div>
      </div>

      {/* Disclaimer */}
      <div style={{ background: 'rgba(88,166,255,0.05)', border: '1px solid rgba(88,166,255,0.2)', borderRadius: 6, padding: '8px 12px', color: '#8b949e', fontSize: 11, marginBottom: 12 }}>
        ⚠ Relationship scores indicate likely shared infrastructure, NOT confirmed same criminal actor. Human review required for attribution.
      </div>

      {/* Graph area */}
      <div style={{ display: 'flex', flex: 1, gap: 12, minHeight: 0 }}>
        {/* Cytoscape Canvas */}
        <div style={{ flex: 1, background: '#161b22', border: '1px solid #21262d', borderRadius: 8, overflow: 'hidden', position: 'relative' }}>
          {graphData?.totalNodes === 0 ? (
            <div style={{ position: 'absolute', top: '50%', left: '50%', transform: 'translate(-50%, -50%)', textAlign: 'center', color: '#8b949e' }}>
              <div style={{ fontSize: 32, marginBottom: 12 }}>◈</div>
              <div style={{ fontSize: 15, marginBottom: 8 }}>No relationships found yet</div>
              <div style={{ fontSize: 12 }}>Submit reports via the AI Analyzer to build the fraud graph.</div>
            </div>
          ) : (
            <div ref={cyRef} style={{ width: '100%', height: '100%' }} />
          )}

          {/* Legend */}
          <div style={{ position: 'absolute', bottom: 12, left: 12, background: 'rgba(13,17,23,0.9)', border: '1px solid #21262d', borderRadius: 6, padding: '8px 12px', fontSize: 11 }}>
            <div style={{ color: '#8b949e', marginBottom: 6, fontWeight: 600 }}>Legend</div>
            {[
              { color: '#ff4444', label: 'Critical Incident' },
              { color: '#f78166', label: 'High Risk Incident' },
              { color: '#58a6ff', label: 'Domain Indicator' },
              { color: '#39d0d8', label: 'Phone Indicator' },
              { color: '#d2a8ff', label: 'Email Indicator' },
            ].map(item => (
              <div key={item.label} style={{ display: 'flex', alignItems: 'center', gap: 6, marginBottom: 3 }}>
                <div style={{ width: 10, height: 10, borderRadius: '50%', background: item.color, flexShrink: 0 }} />
                <span style={{ color: '#8b949e' }}>{item.label}</span>
              </div>
            ))}
          </div>
        </div>

        {/* Detail Panel */}
        {selectedNode && (
          <div style={{ width: 280, background: '#161b22', border: '1px solid #21262d', borderRadius: 8, padding: 16, overflowY: 'auto', flexShrink: 0 }}>
            <h3 style={{ color: '#cdd9e5', fontSize: 14, marginBottom: 12 }}>
              Node Details
              <button onClick={() => { setSelectedNode(null); setNodeDetail(null); }}
                style={{ float: 'right', background: 'none', border: 'none', color: '#8b949e', cursor: 'pointer', fontSize: 16 }}>×</button>
            </h3>

            <div style={{ marginBottom: 12 }}>
              <span style={{ background: 'rgba(88,166,255,0.1)', color: '#58a6ff', padding: '2px 8px', borderRadius: 12, fontSize: 11, fontWeight: 600 }}>
                {String(selectedNode.type).toUpperCase()}
              </span>
            </div>

            <div style={{ marginBottom: 8 }}>
              <div style={{ color: '#484f58', fontSize: 10, marginBottom: 2 }}>LABEL</div>
              <div style={{ color: '#cdd9e5', fontSize: 13, wordBreak: 'break-all' }}>{String(selectedNode.label)}</div>
            </div>

            {selectedNode.type === 'incident' && (
              <>
                {selectedNode.riskScore !== undefined && (
                  <div style={{ marginBottom: 8 }}>
                    <div style={{ color: '#484f58', fontSize: 10, marginBottom: 2 }}>RISK SCORE</div>
                    <div style={{ fontSize: 20, fontWeight: 700, color: '#f78166' }}>{Number(selectedNode.riskScore).toFixed(0)}/100</div>
                  </div>
                )}
                {selectedNode.riskLevel && (
                  <div style={{ marginBottom: 8 }}>
                    <div style={{ color: '#484f58', fontSize: 10, marginBottom: 2 }}>RISK LEVEL</div>
                    <div style={{ color: '#cdd9e5', fontSize: 13 }}>{String(selectedNode.riskLevel)}</div>
                  </div>
                )}
                {selectedNode.reportType && (
                  <div style={{ marginBottom: 8 }}>
                    <div style={{ color: '#484f58', fontSize: 10, marginBottom: 2 }}>REPORT TYPE</div>
                    <div style={{ color: '#cdd9e5', fontSize: 13 }}>{String(selectedNode.reportType)}</div>
                  </div>
                )}
              </>
            )}

            {selectedNode.type !== 'incident' && selectedNode.fullValue && (
              <div style={{ marginBottom: 8 }}>
                <div style={{ color: '#484f58', fontSize: 10, marginBottom: 2 }}>FULL VALUE</div>
                <div style={{ color: '#39d0d8', fontSize: 11, fontFamily: 'monospace', wordBreak: 'break-all' }}>
                  {String(selectedNode.fullValue)}
                </div>
              </div>
            )}

            {/* Full incident detail from API */}
            {nodeDetail && (
              <>
                <div style={{ borderTop: '1px solid #21262d', paddingTop: 12, marginTop: 12 }}>
                  <div style={{ color: '#8b949e', fontSize: 11, fontWeight: 600, marginBottom: 8 }}>CONNECTED TO</div>
                  {((nodeDetail.relationships as unknown[]) || []).length === 0 ? (
                    <div style={{ color: '#484f58', fontSize: 12 }}>No connections found</div>
                  ) : (
                    ((nodeDetail.relationships as Array<Record<string, unknown>>) || []).slice(0, 5).map((r, i) => (
                      <div key={i} style={{ padding: '6px 8px', background: '#0d1117', borderRadius: 4, marginBottom: 4 }}>
                        <div style={{ color: '#58a6ff', fontSize: 12 }}>Report #{String(r.relatedReportId)}</div>
                        <div style={{ color: '#8b949e', fontSize: 11 }}>{String(r.relationshipType).replace(/_/g, ' ')}</div>
                        <div style={{ display: 'flex', justifyContent: 'space-between', marginTop: 2 }}>
                          <span style={{ color: '#484f58', fontSize: 10, fontFamily: 'monospace' }}>{String(r.sharedIndicator).substring(0, 25)}</span>
                          <span style={{ color: Number(r.strength) >= 70 ? '#f78166' : Number(r.strength) >= 35 ? '#e3b341' : '#8b949e', fontSize: 10, fontWeight: 600 }}>
                            {String(r.strengthLabel)}
                          </span>
                        </div>
                      </div>
                    ))
                  )}
                </div>
              </>
            )}

            <div style={{ marginTop: 12, padding: '8px', background: 'rgba(88,166,255,0.05)', borderRadius: 4, color: '#484f58', fontSize: 10 }}>
              ⚠ Relationships indicate shared evidence, not confirmed attribution.
            </div>
          </div>
        )}
      </div>

      {/* Clusters panel */}
      {clusters.length > 0 && (
        <div style={{ marginTop: 12, background: '#161b22', border: '1px solid #21262d', borderRadius: 8, padding: '12px 16px' }}>
          <h3 style={{ color: '#cdd9e5', fontSize: 13, marginBottom: 10 }}>Detected Threat Clusters</h3>
          <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap' }}>
            {(clusters as Array<Record<string, unknown>>).map((c) => (
              <div key={String(c.id)} style={{ background: '#0d1117', border: '1px solid #21262d', borderRadius: 6, padding: '8px 12px' }}>
                <div style={{ color: '#cdd9e5', fontSize: 12, fontWeight: 600 }}>{String(c.name)}</div>
                <div style={{ color: '#8b949e', fontSize: 11 }}>{String(c.reportCount)} reports · Max risk: {Number(c.maxRiskScore).toFixed(0)}</div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};

/**
 * Cytoscape.js visual styling.
 * Colors nodes and edges based on their type and properties.
 */
function getCytoscapeStyles() {
  return [
    // ── Incident nodes ───────────────────────────────────────────
    {
      selector: 'node[type = "incident"]',
      style: {
        'background-color': (ele: { data: (arg0: string) => string; }) => {
          const level = ele.data('riskLevel');
          if (level === 'CRITICAL') return '#ff4444';
          if (level === 'HIGH') return '#f78166';
          if (level === 'MEDIUM') return '#e3b341';
          return '#3fb950';
        },
        'border-width': 2,
        'border-color': '#21262d',
        'width': 40,
        'height': 40,
        'label': 'data(label)',
        'font-size': '10px',
        'color': '#cdd9e5',
        'text-valign': 'bottom',
        'text-margin-y': 4,
      }
    },
    // ── Domain nodes ─────────────────────────────────────────────
    {
      selector: 'node[type = "domain"]',
      style: {
        'background-color': '#1f3a5c',
        'border-width': 2,
        'border-color': '#58a6ff',
        'shape': 'hexagon',
        'width': 36,
        'height': 36,
        'label': 'data(label)',
        'font-size': '9px',
        'color': '#58a6ff',
        'text-valign': 'bottom',
        'text-margin-y': 4,
      }
    },
    // ── Phone nodes ──────────────────────────────────────────────
    {
      selector: 'node[type = "phone"]',
      style: {
        'background-color': '#1a3540',
        'border-width': 2,
        'border-color': '#39d0d8',
        'shape': 'triangle',
        'width': 36,
        'height': 36,
        'label': 'data(label)',
        'font-size': '9px',
        'color': '#39d0d8',
        'text-valign': 'bottom',
        'text-margin-y': 4,
      }
    },
    // ── Email nodes ──────────────────────────────────────────────
    {
      selector: 'node[type = "email"]',
      style: {
        'background-color': '#2d1f4a',
        'border-width': 2,
        'border-color': '#d2a8ff',
        'shape': 'rectangle',
        'width': 36,
        'height': 28,
        'label': 'data(label)',
        'font-size': '9px',
        'color': '#d2a8ff',
        'text-valign': 'bottom',
        'text-margin-y': 4,
      }
    },
    // ── URL nodes ────────────────────────────────────────────────
    {
      selector: 'node[type = "url"]',
      style: {
        'background-color': '#3a2f1a',
        'border-width': 2,
        'border-color': '#e3b341',
        'shape': 'diamond',
        'width': 36,
        'height': 36,
        'label': 'data(label)',
        'font-size': '9px',
        'color': '#e3b341',
        'text-valign': 'bottom',
        'text-margin-y': 4,
      }
    },
    // ── Edges ────────────────────────────────────────────────────
    {
      selector: 'edge',
      style: {
        'line-color': (ele: { data: (arg0: string) => number; }) => {
          const strength = ele.data('strength');
          if (strength >= 70) return '#f78166';
          if (strength >= 35) return '#e3b341';
          return '#484f58';
        },
        'width': (ele: { data: (arg0: string) => number; }) => {
          const strength = ele.data('strength');
          return Math.max(1, strength / 25);
        },
        'line-style': (ele: { data: (arg0: string) => number; }) => ele.data('strength') >= 70 ? 'solid' : 'dashed',
        'target-arrow-shape': 'none',
        'curve-style': 'bezier',
        'opacity': 0.7,
      }
    },
    // ── Selected state ───────────────────────────────────────────
    {
      selector: ':selected',
      style: {
        'border-width': 3,
        'border-color': '#58a6ff',
        'overlay-color': '#58a6ff',
        'overlay-padding': 4,
        'overlay-opacity': 0.1,
      }
    }
  ];
}

export default FraudGraphPage;
