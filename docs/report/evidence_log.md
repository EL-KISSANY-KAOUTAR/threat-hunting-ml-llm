\# Evidence Log — Threat Hunting ML \& LLM



\## Sprint 1 — E1 : Infrastructure et collecte



\*\*Responsable :\*\* Khadija Lakbita  

\*\*Date de vérification :\*\* 24/11/2026



| ID | Élément vérifié | Preuve | Statut |

|---|---|---|---|

| E1-EV-01 | Service Sysmon | Get-Service Sysmon64 : Running | PASS |

| E1-EV-02 | Service Wazuh Agent | Get-Service WazuhSvc : Running | PASS |

| E1-EV-03 | Configuration Sysmon | Sysmon64.exe -c | PASS |

| E1-EV-04 | Collecte locale Windows | Get-WinEvent : événements Sysmon disponibles | PASS |

| E1-EV-05 | Archivage JSON | logall\_json = yes | PASS |

| E1-EV-06 | Transfert des scripts | SCP : transfert réussi | PASS |

| E1-EV-07 | Syntaxe Bash | bash -n export\_baseline.sh | PASS |

| E1-EV-08 | Syntaxe Python | python -m py\_compile | PASS |

| E1-EV-09 | Baseline historique | 2 496 événements, 12 colonnes, 0 ligne invalide | PASS |

| E1-EV-10 | Extraction automatique | 16 779 événements JSONL, 16 780 lignes CSV physiques | PASS |

| E1-EV-11 | Validation du nouveau baseline | 16 779 événements, 0 ligne invalide | PASS |



\### Preuve — Validation du baseline historique



```text

Total events: 2496

Expected columns: 12

Invalid rows: 0

Valid rows: 2496

Validation: PASSED

```



\### Preuve — Validation de la nouvelle extraction



```text

Total events: 16779

Expected columns: 12

Invalid rows: 0

Valid rows: 16779

Validation: PASSED

```



\### Traçabilité Git



| Commit | Description |

|---|---|

| d195223 | Documentation technique |

| 8e36851 | Configurations Sysmon et Wazuh |

| 95eca38 | Scripts d'extraction et de validation testés |



\### Limitations



\- Les événements extraits portent le label `baseline\_unverified`.

\- Les résultats ne constituent pas encore un dataset conforme au contrat C3.

\- Les campagnes expérimentales C2 restent à documenter lors de leur exécution.

\- La communication de bout en bout entre l'agent et le manager n'a pas été retestée pendant cette session.

\- Les tests d'extraction ont été réalisés sur les archives existantes, sans redémarrage des services Wazuh.

\- Les données brutes ne sont pas versionnées dans Git.

