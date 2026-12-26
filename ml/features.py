"""ML-01 : extraction des caracteristiques a partir de lignes du contrat C3.

Entree : un ``pandas.DataFrame`` dont les colonnes portent les noms du contrat C3
(``schemas/C3_dataset_row_v1.schema.json``). Les colonnes non utilisees
(etiquettes, split, identifiants...) peuvent etre presentes : elles sont ignorees.

Sortie : une matrice numerique dense (``numpy.ndarray``), une ligne par alerte,
avec le meme nombre de colonnes a l'entrainement et en test.

Caracteristiques (tableau 3 de l'article A1, adapte au contrat C3) :

====================  ==========================================================
Colonne C3            Caracteristiques produites
====================  ==========================================================
timestamp             month, day, hour, minute (convertis en UTC)
rule_description      one-hot ; description inconnue en test -> que des 0
rule_groups           une colonne 0/1 par groupe vu a l'entrainement (une alerte
                      peut en avoir plusieurs) ; groupe inconnu -> ignore
command_line          TF-IDF ; null -> texte vide ; mot inconnu -> ignore
rule_level            seulement si ``include_rule_level=True``
====================  ==========================================================

Toutes les transformations apprises (categories, groupes, vocabulaire et poids
IDF) sont ajustees pendant ``fit`` uniquement. ``transform`` n'apprend rien.

Ce module ne choisit PAS les lignes d'entrainement : il ne filtre pas selon
``label_gt`` et ne lit jamais les etiquettes. C'est le role du banc d'entrainement
(ML-02 et suivants), qui depend de la cible choisie.
"""
from __future__ import annotations

import numpy as np
import pandas as pd
from scipy import sparse
from sklearn.base import BaseEstimator, TransformerMixin
from sklearn.compose import ColumnTransformer
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder
from sklearn.utils.validation import check_is_fitted

# Colonnes C3 lues par le pipeline (rule_level seulement si l'option est active).
INPUT_COLUMNS = ("timestamp", "rule_description", "rule_groups", "command_line")
RULE_LEVEL_COLUMN = "rule_level"

# Colonnes C3 qui ne doivent JAMAIS devenir des caracteristiques :
# etiquettes (fuite), affectation train/test, identifiants d'execution ou d'alerte.
FORBIDDEN_COLUMNS = ("label_gt", "a1_class", "split", "run_id", "campaign", "alert_id")


# --------------------------------------------------------------------------- outils
def _column(X, name: str) -> pd.Series:
    """Retourne la colonne ``name`` de X (DataFrame, ou tableau a 1 colonne)."""
    if isinstance(X, pd.DataFrame):
        if X.shape[1] == 1:
            return X.iloc[:, 0]
        return X[name]
    if isinstance(X, pd.Series):
        return X
    arr = np.asarray(X, dtype=object)
    return pd.Series(arr.reshape(len(arr), -1)[:, 0])


def _is_missing(value) -> bool:
    """None, NaN ou pd.NA (une liste n'est jamais consideree comme manquante)."""
    if value is None or value is pd.NA:
        return True
    return isinstance(value, float) and np.isnan(value)


# --------------------------------------------------------------------------- timestamp
class TimestampFeatures(BaseEstimator, TransformerMixin):
    """timestamp C3 -> month, day, hour, minute en UTC.

    Sans etat appris. Accepte les formats du contrat (``+0000``, ``+01:00``, ``Z``).
    Une heure absente ou illisible leve une ``ValueError`` : C3 la rend obligatoire.
    """

    def fit(self, X, y=None):
        self.n_features_in_ = 1
        return self

    def transform(self, X):
        check_is_fitted(self, "n_features_in_")
        col = _column(X, "timestamp")
        if col.isna().any():
            raise ValueError("timestamp manquant : obligatoire dans le contrat C3")
        try:
            ts = pd.to_datetime(col, utc=True, format="ISO8601")
        except (ValueError, TypeError) as exc:
            raise ValueError(f"timestamp illisible (format C3 attendu) : {exc}") from exc
        return np.column_stack([ts.dt.month, ts.dt.day, ts.dt.hour, ts.dt.minute]).astype(float)

    def get_feature_names_out(self, input_features=None):
        return np.array(["month", "day", "hour", "minute"], dtype=object)


# --------------------------------------------------------------------------- rule_groups
class MultiHotEncoder(BaseEstimator, TransformerMixin):
    """Liste de groupes -> une colonne 0/1 par groupe vu pendant fit.

    Une alerte peut appartenir a plusieurs groupes (plusieurs 1 sur la ligne).
    null ou liste vide -> ligne de 0. Groupe inconnu en transform -> ignore.
    Une chaine de caracteres est refusee (en CSV, convertir d'abord ``a;b`` en liste).
    """

    def _as_lists(self, X) -> list[list[str]]:
        out = []
        for value in _column(X, "rule_groups"):
            if _is_missing(value):
                out.append([])
            elif isinstance(value, str):
                raise TypeError(
                    "rule_groups doit etre une liste (contrat C3), pas une chaine : "
                    f"{value!r}. En CSV, separer d'abord les groupes sur ';'."
                )
            else:
                out.append([str(g) for g in value])
        return out

    def fit(self, X, y=None):
        groups = sorted({g for row in self._as_lists(X) for g in row})
        self.classes_ = np.array(groups, dtype=object)
        self._index = {g: i for i, g in enumerate(groups)}
        self.n_features_in_ = 1
        return self

    def transform(self, X):
        check_is_fitted(self, "classes_")
        rows = self._as_lists(X)
        out = np.zeros((len(rows), len(self.classes_)), dtype=float)
        for i, row in enumerate(rows):
            for g in row:
                j = self._index.get(g)
                if j is not None:  # groupe inconnu : ignore, rien n'est appris
                    out[i, j] = 1.0
        return out

    def get_feature_names_out(self, input_features=None):
        check_is_fitted(self, "classes_")
        return np.array([f"group={g}" for g in self.classes_], dtype=object)


# --------------------------------------------------------------------------- command_line
class CommandLineTfidf(BaseEstimator, TransformerMixin):
    """command_line -> TF-IDF.

    - command_line null (Linux, evenement non Sysmon...) -> texte vide -> ligne de 0.
    - Si TOUTES les commandes d'entrainement sont nulles ou sans mot, aucun
      vocabulaire n'est appris : le transformateur produit alors 0 colonne
      (``vocabulary_empty_ = True``), en fit comme en transform. Le reste du
      pipeline fonctionne normalement.
    - Mot inconnu en transform -> ignore (vocabulaire et IDF figes au fit).

    Les parametres sont ceux de ``TfidfVectorizer`` ; valeurs par defaut de sklearn
    (minuscules, mots d'au moins 2 caracteres alphanumeriques).
    """

    def __init__(self, max_features=None, min_df=1, ngram_range=(1, 1),
                 token_pattern=r"(?u)\b\w\w+\b"):
        self.max_features = max_features
        self.min_df = min_df
        self.ngram_range = ngram_range
        self.token_pattern = token_pattern

    @staticmethod
    def _texts(X) -> list[str]:
        out = []
        for value in _column(X, "command_line"):
            if _is_missing(value):
                out.append("")
            elif isinstance(value, str):
                out.append(value)
            else:
                raise TypeError(f"command_line doit etre une chaine ou null : {value!r}")
        return out

    def fit(self, X, y=None):
        vectorizer = TfidfVectorizer(
            max_features=self.max_features, min_df=self.min_df,
            ngram_range=self.ngram_range, token_pattern=self.token_pattern,
        )
        try:
            vectorizer.fit(self._texts(X))
        except ValueError as exc:
            if "empty vocabulary" not in str(exc):
                raise
            self.vectorizer_ = None
            self.vocabulary_empty_ = True
        else:
            self.vectorizer_ = vectorizer
            self.vocabulary_empty_ = False
        self.n_features_in_ = 1
        return self

    def transform(self, X):
        check_is_fitted(self, "vocabulary_empty_")
        texts = self._texts(X)
        if self.vocabulary_empty_:
            return sparse.csr_matrix((len(texts), 0), dtype=float)
        return self.vectorizer_.transform(texts)

    def get_feature_names_out(self, input_features=None):
        check_is_fitted(self, "vocabulary_empty_")
        if self.vocabulary_empty_:
            return np.array([], dtype=object)
        return np.array([f"tfidf={w}" for w in self.vectorizer_.get_feature_names_out()],
                        dtype=object)


# --------------------------------------------------------------------------- pipeline
def build_feature_pipeline(*, include_rule_level: bool, tfidf_max_features=None) -> Pipeline:
    """Construit le Pipeline (non ajuste) de caracteristiques ML-01.

    Parametres
    ----------
    include_rule_level : bool, obligatoire
        True : rule_level est ajoute tel quel (protocole A).
        False : rule_level n'est pas lu (protocole B, controle ML-11).
        Pas de valeur par defaut, pour que le choix soit toujours explicite.
    tfidf_max_features : int ou None
        Limite optionnelle du vocabulaire TF-IDF (None = pas de limite).

    Le Pipeline a une seule etape, ``"features"`` ; le banc d'entrainement (ML-02)
    pourra y ajouter le classifieur. Toute autre colonne C3 est ignoree
    (``remainder="drop"``), en particulier ``FORBIDDEN_COLUMNS``.
    """
    if not isinstance(include_rule_level, bool):
        raise TypeError("include_rule_level doit valoir True ou False")

    transformers = [
        ("time", TimestampFeatures(), ["timestamp"]),
        ("description",
         OneHotEncoder(handle_unknown="ignore", sparse_output=False, dtype=float),
         ["rule_description"]),
        ("groups", MultiHotEncoder(), ["rule_groups"]),
        ("cmd", CommandLineTfidf(max_features=tfidf_max_features), ["command_line"]),
    ]
    if include_rule_level:
        transformers.append(("level", "passthrough", [RULE_LEVEL_COLUMN]))

    features = ColumnTransformer(
        transformers,
        remainder="drop",       # etiquettes, split, identifiants : jamais lus
        sparse_threshold=0.0,   # sortie toujours dense : meme type en train et en test
    )
    return Pipeline([("features", features)])


def feature_names(pipeline: Pipeline) -> list[str]:
    """Noms des colonnes produites par un pipeline ajuste (ex. ``time__hour``)."""
    return list(pipeline.named_steps["features"].get_feature_names_out())
