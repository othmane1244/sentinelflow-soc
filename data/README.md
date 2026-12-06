# data/

Dossier non versionné (sauf ce fichier).

```
data/
├── raw/cic-ids2017/     # les 8 CSV « GeneratedLabelledFlows » (TrafficLabelling) de CIC-IDS2017
├── raw/synthetic/       # jeu synthétique produit par ml/make_synthetic.py (tests de la chaîne)
└── processed/           # sortie de ml/prepare_dataset.py : train/val/test/replay .parquet
```

Téléchargement : https://www.unb.ca/cic/datasets/ids-2017.html → `GeneratedLabelledFlows.zip`.
Prendre la version **TrafficLabelling** : elle contient les colonnes `Source IP` / `Destination IP`,
indispensables pour la clé Kafka et l'état par IP dans Flink. La version `MachineLearningCSV`
fonctionne aussi, mais les IP sont alors synthétisées au rejeu.
