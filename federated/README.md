# Apprentissage fédéré (lot optionnel, P3 — EF-19)

Démarre seulement si les lots P1 sont terminés au jour 9 (cahier des charges, section 10).

Plan d'implémentation, en réutilisant le code existant :

- `client.py` : un client par SOC (A, B, C). Il charge sa part non-IID de `data/processed/train.parquet`,
  attend les poids globaux sur `fl-global-model`, entraîne `ml/nets.py:AutoEncoder` pendant 2 à 5 époques,
  puis publie ses poids et la taille de ses données sur `fl-model-updates` (clé = id du client).
- `aggregator.py` : publie les poids initiaux, collecte une mise à jour par client et les combine par
  FedAvg (moyenne pondérée par la taille des données), ou par médiane coordonnée par coordonnée pour
  l'expérience du client malveillant. Puis il republie, sur 10 à 20 rounds.
- `experiments/` : comparaison centralisé, fédéré et local seul (AUC par client), client empoisonné
  (FedAvg contre médiane), bruit gaussien sur les poids (bonus).
- Export final : le modèle global part en ONNX dans `models/autoencoder.onnx`, avec mise à jour de
  `metadata.json`, comme le fait `ml/train_autoencoder.py` (fonction `export_onnx`). Le job 2 le
  recharge à chaud.

Les topics `fl-model-updates` (3 partitions) et `fl-global-model` (1 partition) existent déjà.
