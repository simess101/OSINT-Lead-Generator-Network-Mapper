
import networkx as nx

def compute_betweenness(edges):
    G = nx.Graph()
    for s, rel, d in edges:
        G.add_edge(s, d, label=rel)
    return nx.betweenness_centrality(G, normalized=True)
