"""Dépendances communes des routes."""

from __future__ import annotations

from dataclasses import dataclass, field

from fastapi import Request

from phishguard.api.errors import ApiError
from phishguard.api.pseudonym import ReporterPseudonyms
from phishguard.api.schemas import ModelsInfo
from phishguard.api.service import AnalysisService
from phishguard.api.settings import ApiSettings
from phishguard.api.storage import Database
from phishguard.api.usage import UsageCounter


@dataclass(frozen=True)
class AppState:
    """Ce que le démarrage (``lifespan``) prépare une fois pour toutes les requêtes."""

    settings: ApiSettings
    database: Database
    service: AnalysisService
    models: ModelsInfo
    # Pseudonymes des rapporteurs de retours, clé en mémoire du jour (étape 4.10).
    pseudonyms: ReporterPseudonyms = field(default_factory=ReporterPseudonyms)
    # Totaux d'analyses en mémoire, écrits en base chaque minute (étape 6.12).
    usage: UsageCounter = field(default_factory=UsageCounter)


def app_state(request: Request) -> AppState:
    return request.app.state.phishguard


def analysis_service(request: Request) -> AnalysisService:
    return app_state(request).service


async def require_json(request: Request) -> None:
    """Refuse (415) un corps qui n'est pas déclaré ``application/json``.

    Sans ce contrôle, un navigateur peut envoyer d'un autre site une requête
    ``text/plain`` contenant du JSON sans pré-vérification CORS (« simple request ») :
    exiger ``application/json`` force la pré-vérification.
    """
    media_type = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    if media_type != "application/json":
        raise ApiError(415, "unsupported_media_type", "Corps JSON attendu (application/json).")


CROSS_SITE_FETCH = frozenset({"cross-site", "same-site"})


async def reject_cross_site_form(request: Request) -> None:
    """Refuse (403) un envoi de formulaire déclenché par un autre site.

    ``POST /v1/analyze/email`` est en ``multipart/form-data`` : pour un navigateur, c'est
    une « simple request », envoyée **sans pré-vérification CORS**. N'importe quel site
    pourrait donc faire analyser des emails depuis le navigateur de son visiteur, au
    palier anonyme et sous l'IP de celui-ci (épuisement de son quota). Le navigateur
    déclare l'origine de la requête (``Sec-Fetch-Site``) : venue d'un autre site, elle
    n'est acceptée que d'une origine CORS explicitement autorisée. Un client hors
    navigateur (curl, bot) n'envoie pas cet en-tête et n'est pas concerné.
    """
    site = request.headers.get("sec-fetch-site", "").strip().lower()
    if site not in CROSS_SITE_FETCH:
        return
    origin = request.headers.get("origin", "")
    if origin and origin in app_state(request).settings.cors_allowed_origins:
        return
    raise ApiError(403, "cross_site_forbidden", "Envoi depuis un autre site refusé.")
