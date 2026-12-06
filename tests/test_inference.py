"""Tests de cyberstream_common.inference avec de petits modèles ONNX construits à la main.

Nécessite numpy, onnx et onnxruntime (image ml) :
    docker compose run --rm ml python -m unittest tests.test_inference -v
"""
import importlib.util
import json
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "common"))

DEPS = all(importlib.util.find_spec(m) is not None for m in ("numpy", "onnx", "onnxruntime"))
FEATURES = ["flow_duration", "tot_fwd_pkts", "flow_pkts_s"]
CLASSES = ["Normal", "DoS", "PortScan"]


def write_models(directory: Path, version: str, ae_threshold: float = 1.0, suffix: str = "",
                 **meta_extra) -> None:
    """Petits modèles ONNX ; ``suffix`` donne des noms de fichiers propres à la version
    (classifier-v2.onnx), ``meta_extra`` complète ou remplace des champs de metadata.json."""
    import numpy as np
    import onnx
    from onnx import TensorProto, helper, numpy_helper

    # Classifieur : probabilités = softmax(x · W) ; W rend « DoS » dominant quand flow_pkts_s est grand.
    w = np.array([[2.0, 0.0, 0.0], [0.0, 0.0, 3.0], [0.0, 4.0, 0.0]], dtype=np.float32)
    clf = helper.make_graph(
        [helper.make_node("MatMul", ["input", "W"], ["logits"]),
         helper.make_node("Softmax", ["logits"], ["probabilities"], axis=1),
         helper.make_node("ArgMax", ["probabilities"], ["label"], axis=1, keepdims=0)],
        "clf", [helper.make_tensor_value_info("input", TensorProto.FLOAT, [None, 3])],
        [helper.make_tensor_value_info("label", TensorProto.INT64, [None]),
         helper.make_tensor_value_info("probabilities", TensorProto.FLOAT, [None, 3])],
        [numpy_helper.from_array(w, "W")])
    clf_file, ae_file = f"classifier{suffix}.onnx", f"autoencoder{suffix}.onnx"
    onnx.save(helper.make_model(clf, opset_imports=[helper.make_opsetid("", 15)]), directory / clf_file)

    # « Autoencodeur » : reconstruit x / 2 ; erreur = mean((x/2)²) = mean(x²) / 4.
    half = np.eye(3, dtype=np.float32) * 0.5
    ae = helper.make_graph(
        [helper.make_node("MatMul", ["input", "H"], ["output"])],
        "ae", [helper.make_tensor_value_info("input", TensorProto.FLOAT, [None, 3])],
        [helper.make_tensor_value_info("output", TensorProto.FLOAT, [None, 3])],
        [numpy_helper.from_array(half, "H")])
    onnx.save(helper.make_model(ae, opset_imports=[helper.make_opsetid("", 15)]), directory / ae_file)

    meta = {"version": version, "features": FEATURES, "classes": CLASSES,
            "scaler": {"mean": [0, 0, 0], "scale": [1, 1, 1]},
            "classifier": {"file": clf_file},
            "autoencoder": {"threshold": ae_threshold, "file": ae_file}}
    meta.update(meta_extra)
    (directory / "metadata.json").write_text(json.dumps(meta), encoding="utf-8")


@unittest.skipUnless(DEPS, "numpy / onnx / onnxruntime absents")
class DetectorTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_no_models_returns_none(self):
        from cyberstream_common.inference import Detector

        detector = Detector(str(self.dir))
        self.assertFalse(detector.ready)
        self.assertIsNone(detector.detect("e1", {"flow_pkts_s": 10}))

    def test_attack_with_anomaly_is_critical(self):
        from cyberstream_common.inference import Detector

        write_models(self.dir, "v1")
        alert = Detector(str(self.dir)).detect("e1", {"flow_pkts_s": 10.0})
        self.assertEqual(alert["type"], "DoS")
        self.assertEqual(alert["severity"], "critical")          # p ≈ 1 et erreur 25 > seuil 1
        self.assertEqual(alert["detector"], "classifier+autoencoder")
        self.assertEqual(alert["technique"], "T1499")

    def test_normal_flow_gives_no_alert(self):
        from cyberstream_common.inference import Detector

        write_models(self.dir, "v1")
        self.assertIsNone(Detector(str(self.dir)).detect("e1", {"flow_duration": 1.0}))

    def test_zero_duration_flow_is_not_scored(self):
        """Aucun flux de durée nulle dans CIC-IDS2017 préparé : le modèle ne les note pas."""
        from cyberstream_common.inference import Detector, scorable

        write_models(self.dir, "v1")
        detector = Detector(str(self.dir))
        self.assertIsNotNone(detector.detect("e1", {"flow_duration": 5.0, "flow_pkts_s": 10.0}))
        self.assertIsNone(detector.detect("e2", {"flow_duration": 0.0, "flow_pkts_s": 10.0}))
        self.assertIsNone(detector.score({"flow_duration": "0", "flow_pkts_s": 10.0}))
        self.assertTrue(scorable({"flow_pkts_s": 10.0}))           # durée absente : noté
        self.assertTrue(scorable({"flow_duration": "abc"}))
        self.assertFalse(scorable({"flow_duration": -3}))

    def test_missing_and_bad_values_are_zeroed(self):
        from cyberstream_common.inference import Detector

        write_models(self.dir, "v1")
        detector = Detector(str(self.dir))
        x = detector.vectorize({"flow_duration": float("nan"), "tot_fwd_pkts": "abc"})
        self.assertEqual(x.tolist(), [[0.0, 0.0, 0.0]])

    def test_hot_reload_on_new_version(self):
        from cyberstream_common.inference import Detector

        write_models(self.dir, "v1", ae_threshold=1.0)
        detector = Detector(str(self.dir), reload_s=0)
        self.assertEqual(detector.detect("e1", {"flow_pkts_s": 10.0})["severity"], "critical")
        write_models(self.dir, "v2", ae_threshold=1000.0)      # nouveau seuil : plus d'anomalie
        time.sleep(0.01)
        self.assertEqual(detector.detect("e1", {"flow_pkts_s": 10.0})["severity"], "high")
        self.assertEqual(detector.version, "v2")

    def test_corrupt_metadata_keeps_previous_models(self):
        from cyberstream_common.inference import Detector

        write_models(self.dir, "v1")
        detector = Detector(str(self.dir), reload_s=0)
        (self.dir / "metadata.json").write_text("{pas du json", encoding="utf-8")
        self.assertIsNotNone(detector.detect("e1", {"flow_pkts_s": 10.0}))
        self.assertEqual(detector.version, "v1")

    # ---------------------------------------------------------------- P0.2 / P1.1 : chaîne déployée
    def test_signed_log1p_transform_matches_training(self):
        import numpy as np
        from cyberstream_common.inference import Detector
        from cyberstream_common.preprocessing import preprocess

        write_models(self.dir, "v1", transform="signed_log1p",
                     scaler={"mean": [1.0, 0.0, 2.0], "scale": [2.0, 1.0, 0.5]})
        detector = Detector(str(self.dir))
        self.assertEqual(detector.transform, "signed_log1p")
        raw = {"flow_duration": 99.0, "tot_fwd_pkts": -3.0, "flow_pkts_s": 0.0}
        expected = (np.sign([99.0, -3.0, 0.0]) * np.log1p(np.abs([99.0, -3.0, 0.0])) - [1.0, 0.0, 2.0]) / [2.0, 1.0, 0.5]
        np.testing.assert_allclose(detector.vectorize(raw)[0], expected, rtol=1e-6)
        # ml/ (entraînement, calibration, évaluation) passe par la même fonction
        np.testing.assert_allclose(
            preprocess([[99.0, -3.0, 0.0]], detector.mean, detector.scale, "signed_log1p"),
            detector.vectorize(raw))

    def test_decision_thresholds_come_from_metadata(self):
        from cyberstream_common.inference import Detector

        # flow_pkts_s = 0,5 : DoS avec p ≈ 0,79, pas d'anomalie (erreur 0,02 < 1)
        write_models(self.dir, "v1")
        self.assertEqual(Detector(str(self.dir)).detect("e1", {"flow_pkts_s": 0.5})["severity"], "low")
        write_models(self.dir, "v2", decision={"attack_low": 0.8, "attack_high": 0.95})
        detector = Detector(str(self.dir))
        self.assertEqual((detector.attack_low, detector.attack_high), (0.8, 0.95))
        self.assertIsNone(detector.detect("e1", {"flow_pkts_s": 0.5}))       # sous le seuil calibré
        self.assertEqual(detector.detect("e2", {"flow_pkts_s": 10.0})["severity"], "critical")

    def test_per_class_thresholds(self):
        from cyberstream_common.inference import Detector

        # DoS (p ≈ 0,79 pour flow_pkts_s = 0,5) : seuil propre à DoS relevé à 0,9 -> plus d'alerte ;
        # PortScan (p ≈ 0,79 pour tot_fwd_pkts ≈ 0,67) garde le seuil global 0,6 -> alerte low.
        write_models(self.dir, "v1", decision={"attack_low": 0.6, "attack_high": 0.9,
                                               "class_low": {"DoS": 0.9}, "class_high": {"DoS": 0.99}})
        detector = Detector(str(self.dir))
        self.assertEqual(detector.thresholds("DoS"), (0.9, 0.99))
        self.assertEqual(detector.thresholds("PortScan"), (0.6, 0.9))
        self.assertIsNone(detector.detect("e1", {"flow_pkts_s": 0.5}))
        self.assertEqual(detector.detect("e2", {"tot_fwd_pkts": 0.67})["severity"], "low")
        # p ≈ 1 et anomalie : critical malgré le seuil high de DoS à 0,99
        self.assertEqual(detector.detect("e3", {"flow_pkts_s": 10.0})["severity"], "critical")

    def test_versioned_file_names(self):
        from cyberstream_common.inference import Detector

        write_models(self.dir, "v1", suffix="-v1")
        detector = Detector(str(self.dir), reload_s=0)
        self.assertTrue(detector.ready)
        self.assertFalse((self.dir / "classifier.onnx").exists())
        write_models(self.dir, "v2", ae_threshold=1000.0, suffix="-v2")
        self.assertEqual(detector.detect("e1", {"flow_pkts_s": 10.0})["severity"], "high")
        self.assertEqual(detector.version, "v2")

    def test_invalid_new_version_keeps_previous_models(self):
        from cyberstream_common.inference import Detector

        write_models(self.dir, "v1")
        detector = Detector(str(self.dir), reload_s=0)
        bad_versions = {
            "v2": {"features": FEATURES + ["syn_flag_cnt"], "scaler": {"mean": [0] * 4, "scale": [1] * 4}},
            "v3": {"transform": "racine_carree"},
            "v4": {"decision": {"attack_low": 0.95, "attack_high": 0.9}},
            "v4b": {"decision": {"class_low": {"DoS": 0.95}, "class_high": {"DoS": 0.9}}},
            "v4c": {"decision": {"class_low": {"Inconnue": 0.7}}},
        }
        for version, extra in bad_versions.items():
            write_models(self.dir, version, **extra)
            alert = detector.detect("e1", {"flow_pkts_s": 10.0})
            self.assertEqual(detector.version, "v1", version)
            self.assertEqual(alert["severity"], "critical", version)
        write_models(self.dir, "v5", ae_threshold=1000.0)                     # version correcte suivante
        self.assertEqual(detector.detect("e1", {"flow_pkts_s": 10.0})["severity"], "high")
        self.assertEqual(detector.version, "v5")

    def test_invalid_models_at_start_do_not_raise(self):
        from cyberstream_common.inference import Detector

        write_models(self.dir, "v1", transform="racine_carree")
        detector = Detector(str(self.dir))
        self.assertFalse(detector.ready)
        self.assertIsNone(detector.detect("e1", {"flow_pkts_s": 10.0}))

    def test_inference_latency(self):
        from cyberstream_common.inference import Detector

        write_models(self.dir, "v1")
        detector = Detector(str(self.dir))
        start = time.perf_counter()
        for i in range(2000):
            detector.score({"flow_pkts_s": float(i % 7)})
        per_flow_us = (time.perf_counter() - start) / 2000 * 1e6
        print(f"\n  inférence classifieur + autoencodeur : {per_flow_us:.0f} µs / flux")
        self.assertLess(per_flow_us, 1000)


if __name__ == "__main__":
    unittest.main()
