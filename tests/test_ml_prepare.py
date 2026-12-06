"""Tests de la préparation de CIC-IDS2017 et de la calibration des seuils (ml/).

Nécessite numpy et pandas (image ml) :
    docker compose run --rm ml python -m unittest tests.test_ml_prepare -v
"""
import importlib.util
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "common"))
sys.path.insert(0, str(ROOT / "ml"))

DEPS = all(importlib.util.find_spec(m) is not None for m in ("numpy", "pandas"))


@unittest.skipUnless(DEPS, "numpy / pandas absents")
class ParseTimeTest(unittest.TestCase):
    def test_twelve_hour_clock_without_am_pm(self):
        import pandas as pd
        from prepare_dataset import parse_time

        # Fichiers du mardi au vendredi : « d/m/yyyy H:MM », 1 h à 7 h = après-midi
        t = parse_time(pd.Series(["7/7/2017 9:05", "7/7/2017 12:30", "7/7/2017 1:15", "7/7/2017 5:02"]))
        self.assertEqual([x.strftime("%Y-%m-%d %H:%M") for x in t],
                         ["2017-07-07 09:05", "2017-07-07 12:30", "2017-07-07 13:15", "2017-07-07 17:02"])
        self.assertTrue(t.is_monotonic_increasing)

    def test_monday_format_with_seconds(self):
        import pandas as pd
        from prepare_dataset import parse_time

        t = parse_time(pd.Series(["03/07/2017 08:55:58", "03/07/2017 03:01:02", " 03/07/2017 11:59:59 "]))
        self.assertEqual([x.strftime("%Y-%m-%d %H:%M:%S") for x in t],
                         ["2017-07-03 08:55:58", "2017-07-03 15:01:02", "2017-07-03 11:59:59"])

    def test_unreadable_timestamp_is_nat(self):
        import pandas as pd
        from prepare_dataset import parse_time

        self.assertTrue(parse_time(pd.Series(["pas une date"])).isna().all())


@unittest.skipUnless(DEPS, "numpy / pandas absents")
class ChronoSplitTest(unittest.TestCase):
    def frame(self):
        import numpy as np
        import pandas as pd

        rows = []
        for day in range(2):
            for label, n in (("BENIGN", 1000), ("DoS Hulk", 400)):
                times = pd.Timestamp(f"2017-07-0{day + 3} 09:00") + pd.to_timedelta(
                    np.random.default_rng(day).permutation(n), unit="s")
                rows += [{"file_order": day, "raw_label": label, "time": t, "row_order": i}
                         for i, t in enumerate(times)]
        return pd.DataFrame(rows)

    def test_each_day_and_label_is_split_in_time_order(self):
        from prepare_dataset import chrono_split

        df = self.frame()
        parts = chrono_split(df, train=0.70, val=0.15, purge=0.01)
        for key, group in df.groupby(["file_order", "raw_label"]):
            got = {name: part[(part["file_order"] == key[0]) & (part["raw_label"] == key[1])]
                   for name, part in parts.items()}
            n = len(group)
            self.assertEqual(len(got["train"]), round(n * 0.70))
            gap = int(n * 0.01)
            self.assertEqual(len(got["val"]), round(n * 0.85) - round(n * 0.70) - gap)
            self.assertEqual(len(got["test"]), n - round(n * 0.85) - gap)
            # tout le train précède la validation, qui précède tout le test (pas de fuite temporelle)
            self.assertLess(got["train"]["time"].max(), got["val"]["time"].min())
            self.assertLess(got["val"]["time"].max(), got["test"]["time"].min())

    def test_no_row_in_two_splits(self):
        from prepare_dataset import chrono_split

        df = self.frame()
        parts = chrono_split(df)
        idx = [set(p.index) for p in parts.values()]
        self.assertFalse(idx[0] & idx[1] or idx[0] & idx[2] or idx[1] & idx[2])


@unittest.skipUnless(DEPS, "numpy / pandas absents")
class ContradictoryTest(unittest.TestCase):
    def test_same_features_with_two_labels(self):
        import pandas as pd
        from cyberstream_common.features import CANONICAL_FEATURES
        from prepare_dataset import contradictory

        base = {f: 1.0 for f in CANONICAL_FEATURES}
        df = pd.DataFrame([{**base, "label": "Normal"}, {**base, "label": "DoS"},
                           {**base, "flow_duration": 2.0, "label": "Normal"}])
        self.assertEqual(contradictory(df).tolist(), [True, True, False])


@unittest.skipUnless(DEPS, "numpy / pandas absents")
class CalibrationTest(unittest.TestCase):
    def test_smallest_threshold_respects_budget_and_floor(self):
        import numpy as np
        from calibrate import smallest_threshold

        # 10 000 flux normaux, dont 6 classés attaque avec ces probabilités
        scores = np.array([0.62, 0.7, 0.85, 0.93, 0.991, 0.999], dtype=np.float32)
        t, ok = smallest_threshold(scores, 10_000, 0.0002, 0.6)          # 2 FP permis
        self.assertTrue(ok)
        self.assertLessEqual(int((scores >= t).sum()), 2)
        self.assertGreater(t, 0.93)
        self.assertLessEqual(t, 0.991)
        # budget large : on garde le seuil du cahier
        self.assertEqual(smallest_threshold(scores, 10_000, 0.01, 0.6), (0.6, True))
        # jamais sous le plancher
        self.assertEqual(smallest_threshold(scores, 10_000, 0.01, 0.9), (0.9, True))

    def test_per_class_thresholds_spend_budget_where_it_costs_least(self):
        import numpy as np
        from calibrate import per_class_thresholds

        # DoS : 5 faux positifs entre 0,7 et 0,95, vrais DoS presque tous à 0,999.
        # Bot : 1 faux positif à 0,65, vrais Bot entre 0,62 et 0,8.
        fp = {"DoS": np.array([0.7, 0.8, 0.9, 0.93, 0.95]), "Bot": np.array([0.65])}
        tp = {"DoS": np.r_[np.full(98, 0.999), [0.75, 0.85]], "Bot": np.linspace(0.62, 0.8, 10)}
        n_true = {"DoS": 100, "Bot": 10}
        thr, ok = per_class_thresholds(fp, tp, n_true, allowed=1, floor=0.6)
        self.assertTrue(ok)
        # le budget (1 faux positif) est dépensé sur Bot, dont le seuil ne bouge pas ;
        # c'est le seuil de DoS qui monte au-dessus de tous ses faux positifs
        self.assertEqual(thr["Bot"], 0.6)
        self.assertGreater(thr["DoS"], 0.95)
        self.assertLessEqual(thr["DoS"], 0.999)
        total_fp = sum(int((fp[c] >= thr[c]).sum()) for c in fp)
        self.assertLessEqual(total_fp, 1)
        # un seuil global au même budget aurait sacrifié Bot
        from calibrate import smallest_threshold
        g, _ = smallest_threshold(np.r_[fp["DoS"], fp["Bot"]], 10_000, 1 / 10_000, 0.6)
        self.assertGreater(g, 0.8)

    def test_unreachable_budget(self):
        import numpy as np
        from calibrate import smallest_threshold

        scores = np.ones(50, dtype=np.float32)                               # p = 1,0 exactement
        self.assertEqual(smallest_threshold(scores, 1000, 0.001, 0.6), (1.0, False))


if __name__ == "__main__":
    unittest.main()
