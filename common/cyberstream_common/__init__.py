"""Code partagé de CyberStream AI.

Ce paquet ne dépend que de la bibliothèque standard (sauf ``inference``, qui
importe numpy et onnxruntime à la demande) : il s'installe tel quel dans
l'image Flink (Python 3.10), l'API (3.11) et se teste sous n'importe quel
Python >= 3.9.
"""

__version__ = "0.1.0"
