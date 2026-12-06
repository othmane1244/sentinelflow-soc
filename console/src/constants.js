export const SEVERITIES = ["critical", "high", "medium", "low"];

export const SEVERITY_LABEL = {
  critical: "Critique",
  high: "Haute",
  medium: "Moyenne",
  low: "Basse",
};

export const SEVERITY_RANK = { critical: 3, high: 2, medium: 1, low: 0 };

export const STATUSES = ["new", "in_progress", "resolved", "false_positive"];

export const STATUS_LABEL = {
  new: "Nouvelle",
  in_progress: "En cours",
  resolved: "Résolue",
  false_positive: "Faux positif",
};

export const CLOSED = new Set(["resolved", "false_positive"]);

export const DETECTOR_LABEL = {
  classifier: "Classifieur",
  autoencoder: "Autoencodeur",
  cep: "Règle CEP",
};

// Tactiques MITRE ATT&CK couvertes par les détecteurs (voir common/cyberstream_common/mitre.py)
export const TACTICS = [
  { name: "Discovery", techniques: [["T1046", "Network Service Discovery"]] },
  { name: "Credential Access", techniques: [["T1110", "Brute Force"]] },
  {
    name: "Initial Access",
    techniques: [
      ["T1190", "Exploit Public-Facing Application"],
      ["T1078", "Valid Accounts"],
    ],
  },
  { name: "Command & Control", techniques: [["T1071", "Application Layer Protocol"]] },
  {
    name: "Impact",
    techniques: [
      ["T1498", "Network Denial of Service"],
      ["T1499", "Endpoint Denial of Service"],
    ],
  },
];
