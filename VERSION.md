# VERSION.md — changelog

## [unreleased] — 2027-01-01 — Preuve Lean de `ZKNOX_falcon1024_verity` (528 592 gas)

Réunit `falcon1024-verity` et `falcon512-lean`. Aucun contrat ni noyau modifié,
gas inchangé. `lean/Falcon1024v` prouve le bytecode du contrat et de ses trois
noyaux, de la première instruction au RETURN ou au REVERT :
- `verify_iff` : `verify` rend vrai si et seulement si les champs sont sous q et
  Falcon-1024 accepte la signature, pour toute longueur de message, sans
  hypothèse sur Keccak ;
- `verify_false`, `verify_rev`, `verify_len`, `verify_hash` : les autres issues ;
- `same` : même réponse que `ZKNOX_falcon1024` sur le même calldata ;
- `pin_*` : les trois empreintes de `ZKNOX_falcon1024_verity_kernels.sol` sont
  celles des octets prouvés.

Axiomes : `propext`, `Classical.choice`, `Quot.sound`. Ce qui reste ouvert
(constructeur, gas, calldata mal formé, décodage NIST) est dans `lean/README.md`.

## [unreleased] — 2027-01-01 — Falcon-512 sans indice sur deux noyaux générés, prouvé en Lean — 372 960 → 306 739

Un vérificateur ajouté, `ZKNOX_falcon512`, contrats existants inchangés
(ADR-018, `doc/falcon512.md`). Reçu moyen, 100 clés, proxy ERC-1967 froid :

| | `ZKNOX_falcon8` | `ZKNOX_falcon512` |
|---|---:|---:|
| Osaka | 372 960 | **306 739** (−17,8 %) |
| Bogota | 367 760 | **301 939** (−17,9 %) |
| appel direct, moyenne des KAT 0 à 9 | | 269 184 |

195/195 tests, dont 7 nouveaux. Preuve Lean du bytecode du contrat et des
deux noyaux, `lean/Falcon512`.

## [unreleased] — 2026-12-30 — Falcon-512 et Falcon-1024 avec SHAKE256 à quatre voies et indice

Quatre vérificateurs ajoutés, contrats existants inchangés (ADR-017,
`doc/falcon4x.md`). Reçu moyen, 100 clés, proxy ERC-1967 froid :

| | avant | clé dans le calldata | clé préparée |
|---|---:|---:|---:|
| Falcon-512, Osaka | 372 960 | **291 195** | **275 331** |
| Falcon-512, Bogota | 367 760 | **273 384** | **258 020** |
| Falcon-1024, Osaka | 711 907 | **536 535** | **502 007** |
| Falcon-1024, Bogota | 706 707 | **506 446** | **472 418** |

188/188 tests, dont 9 nouveaux.

## [unreleased] — 2026-12-23 — Falcon-1024 sur trois noyaux générés, arithmétique en phase, fonctions de mots Verity — 645 502 → 528 592

### Measured
| | `ZKNOX_falcon1024` | `ZKNOX_falcon1024_verity` |
|---|---:|---:|
| `verify`, KAT 0 (`testBenchVerifyNIST1024`, `testBenchVerifyNIST1024Verity`) | 645 502 | **528 592** (−18,1 %) |
| moyenne sur les KAT 0 à 9 | 654 220 | 530 565 |
| 100 KAT NIST en transactions séparées, exécution moyenne | 908 075 | **756 291** (−16,7 %) |
| les mêmes, reçu entier avec calldata | 1 017 462 | 865 678 |
| création, helper ou noyau de hachage compris | 9 640 856 | 12 373 434 |

Trace du KAT 0, comptes froids : `verify` 514 818, dont noyau hash-to-point
368 399 (17 permutations), noyau direct 46 554, noyau inverse 89 402, hôte
10 463 (7 800 pour les trois comptes froids). Les deux noyaux arithmétiques
coûtent la même chose pour toute entrée. Profil par section
(`pythonref/check_verity1024.py --profile`) : plage de s2 1 781, norme de s2
14 073, passage des champs de 16 bits aux lanes 8 028, six couches 22 672 ;
plage de la clé 1 782, septième couche et produits 28 371, couches t = 8 à 32
13 054, couches t = 64 à 256 14 873, dernière couche avec le point haché et la
norme 31 322.

197/197 tests : les 179 d'avant, inchangés, 17 dans
`test/falcon1024_verity.t.sol` et l'entrée de bench. Tailles : noyau
hash-to-point 14 308 octets, noyau direct 20 577, noyau inverse 20 136, hôte
1 468 ; données de création 43 023 octets (limite EIP-3860 : 49 152). Les
transactions sont mesurées sur Anvil (Cancun) par
`pythonref/bench_verity1024.py`, qui retrouve à l'unité les 908 075 et
1 017 462 de l'entrée précédente.

### Contenu (ADR-019)
- `src/ZKNOX_falcon1024_verity.sol` : même `verify(bytes,bytes,uint256[],uint256[])`,
  même sel, même forme de clé, même décision que `ZKNOX_falcon1024`, qui reste
  en place comme référence. Le constructeur reçoit l'adresse du noyau
  hash-to-point et les deux runtimes arithmétiques.
- `test/h2p1024.hex` (`pythonref/gen_h2p1024.py`) : SHAKE256 sur le cœur
  Keccak-f[1600] empaqueté d'ETHDILITHIUM V20, échantillonnage dans le noyau,
  nombre de permutations de la définition.
- `verity/` : émetteur Lean des deux noyaux arithmétiques (`Asm.lean`,
  `Emit1024.lean`), 21 fonctions de mots Verity et 8 lemmes
  (`Words1024.lean`), exécution symbolique des octets émis
  (`Symbolic.lean`) et comparaison avec la composition des fonctions Verity
  (`Check1024.lean`). Les runtimes ne sont écrits que si la comparaison passe.
  `rebuild.sh` régénère tout, `test.sh` rejoue les contrôles.
- `pythonref/model_verity1024.py`, `check_verity1024.py`,
  `bench_verity1024.py` : modèle mot à mot, mini-EVM avec gas, mesure en
  transactions.
- `test/Benchmarks.t.sol` : `testBenchVerifyNIST1024Verity`. `README.md` : une
  ligne du tableau.

### Branche
`falcon1024-verity`, partie de `exp/pq-verifier-gas` (78e591f). Lean 4.36.0,
Verity épinglé à `ab64f5c457402b63f499b6b3a3fe78a5b9098239`, comme
`mldsa-verity` d'ETHDILITHIUM (742604e), d'où viennent le cœur Keccak, le
principe de l'arithmétique en phase et le découpage hôte / noyaux.

## [unreleased] — 2026-12-13 — Falcon-1024 sur le helper diagonal, norme de s2 commune aux deux tailles — 767 605 → 645 502

### Measured
| | avant | après |
|---|---:|---:|
| `ZKNOX_falcon1024.verify`, KAT 0 (`testBenchVerifyNIST1024`) | 767 605 | **645 502** (−15,9 %) |
| moyenne sur les KAT 0 à 9 | 780 152 | 654 220 |
| 100 KAT NIST en transactions séparées, exécution moyenne | 1 106 582 | **908 075** (−17,9 %) |
| les mêmes, reçu entier avec calldata | 1 215 969 | 1 017 462 |

Profil interne (`test/profile1024.t.sol`, moyennes sur dix KAT) : norme et
contrôle de s2 23 709 → 21 141, produit avec contrôle de la clé
164 666 → 163 520, hash-to-point et norme de s1 576 658 → 454 970.

179/179 tests, inchangés. Runtime de `ZKNOX_falcon1024` : 21 210 → 20 829
octets. Même helper que `ZKNOX_falcon8` (entrée suivante, ADR-016), même code
hash lié.

- `_s2NormCompact1024` appelle `_s2NormWords(c, 64)` : le SWAR dupliqué
  disparaît de `ZKNOX_falcon1024_core.sol`.
- `_f10ProdSub` : contrôle de la clé par `or(C, C + (2¹⁵ − q))`, comme
  `_fw8Sub` ; `pythonref/gen_ntt1024.py` régénère `ZKNOX_NTT_falcon1024.sol`
  à l'octet près.
- Le sampler est celui de Falcon-512 (`hashToPointNormS1c`) ; rien n'est
  propre à 1024 dans le hash-to-point.

### Branches
`exp/pq-verifier-gas` porte désormais Falcon-512 et Falcon-1024 : elle avance
sur `exp/falcon1024` (9e303a8) puis reçoit ce changement en un seul commit.
`exp/falcon1024` n'est plus alimentée.

## [unreleased] — 2026-12-13 — helper Keccak-f[1600] diagonal appelé en lanes propres, normes par produits complémentaires — 405 629 → 340 168

### Measured
| | avant | après |
|---|---:|---:|
| une permutation, entrée 800 octets (mini-EVM, `check_keccak_diagonal.py`) | 29 312 | **21 811** (−25,6 %) |
| une permutation, entrée 801 octets | 28 227 | 22 737 |
| `ZKNOX_falcon8.verify`, message de 32 octets (`testBenchVerifyNIST`) | 405 629 | **340 168** (−16,1 %) |
| `test_gas_verify_8` | 471 660 | 406 199 |
| 100 KAT NIST en transactions séparées, exécution moyenne | 741 974 | **600 725** (−19,0 %) |
| les mêmes, reçu entier avec calldata | 821 448 | 680 199 |

158/158 tests, les mêmes qu'avant : aucun fichier de test ne change, hors le
bytecode du helper. Helper de 23 833 octets (23 062 avant, 743 sous la limite
EIP-170), code hash
`0x00f497d8e04ceac8ae4430fb0b09a92b890b5bd49526c3d11510987d9c7beeab`, mêmes
trois entrées (800, 801, éponge). Runtime de `ZKNOX_falcon8` : 18 059 → 17 653
octets. Les transactions sont mesurées sur Anvil (Cancun), helper froid à
chaque appel, messages de 33 à 3 300 octets ; exécution = reçu − 21 000 −
calldata.

### Helper diagonal (ADR-016)
- `pythonref/gen_keccak_diagonal.py` génère `test/f1600_zknox.hex`,
  `pythonref/check_keccak_diagonal.py` le rejoue au mini-EVM. Le cœur vient du
  générateur ML-DSA d'ETHDILITHIUM (`perf/dot-kernels`, 5490308), lui-même
  issu de la PR #615 de pq-ratchets ; les attributions MIT sont en tête du
  générateur.
- Le vérifieur appelle l'entrée 800 : 25 mots d'une lane. L'absorption écrit
  les lanes sans les répliquer, le sampler assemble quatre lanes par décalages.
  `_f1600Resident`, `_absorbResident` et `_xorBlockResident` (entrée 801)
  restent pour les tests.
- `pythonref/gen_keccak_helper.py` reste le générateur du helper d'ADR-015.
  Les commandes des entrées plus anciennes concernent les anciens helpers.

### Normes par produits complémentaires
- Avec H = 6144 et z centré, (H + z)(H − z) = H² − z². La norme part de n·H²
  et retire les produits. H + z = (r + H) mod q s'obtient par un décalage et un
  −q conditionnel, H − z par 2H − (H + z) : plus de repli sur |z|.
- Les seize champs sont multipliés contre leurs huit paires renversées (trois
  étapes de renversement au lieu de quatre). Le chiffre 7, en base 2³², de la
  somme des deux produits est la somme cherchée : les chiffres plus bas
  restent sous 14·12288², celui-ci sous 16·H².
- `_s2NormWords(c, mots)` sert les deux tailles.
- Sampler : la somme, sous 5q, est ramenée à (x + H) mod q par
  j = ⌊11(⌊x/4096⌋ + 1)/32⌋ et un −q conditionnel ; x + H − jq reste dans
  [2043, 14335].

### Contrôles de plage
- s2 et clé : `or(v, v + (2¹⁵ − q))` accumulé sur les mots, bit 15 de chaque
  champ lu une fois après la boucle. Un champ ≥ q est signalé, retenues entre
  champs comprises ; le sens du contrôle ne change pas.
- Champs rejetés du sampler retirés par un seul masque ; lanes en reste d'un
  bloc copiées par `mcopy`.

### Vérifié à l'intégration
- Helper et sources NTT (`ZKNOX_NTT_falcon8.sol`, `ZKNOX_NTT_falcon_fused.sol`)
  régénérés à l'octet près depuis leurs générateurs.
- Mini-EVM : 1 666 états par entrée, dont les 1 600 états à un bit, et 287
  longueurs SHAKE256.
- Identités arithmétiques rejouées par un calcul indépendant : plage exacte
  sur les 65 536 valeurs d'un champ, réduction sur [0, 5q), 65 536 motifs de
  rejet, bornes de retenue.
- Cœurs comparés à ceux du commit précédent, à la norme exacte : 2 000 tirages
  par taille, 640 cas hors plage (s2 et clé), entrées saturées. Test non
  livré, il demande les deux arbres côte à côte.
- 100 KAT rejoués en transactions : reçus identiques à ceux du tableau, avec
  pour chaque KAT un bit du message inversé, un coefficient de s2 hors plage
  et un coefficient de clé hors plage rejetés.

### Limites
- Le cœur diagonal est du code tiers. Sa preuve symbolique (vérifieur de
  pq-ratchets) n'a pas été rejouée ici.
- Le sampler ne lit pas en groupe court les lanes qu'un bloc laisse en reste :
  une permutation de plus que la définition quand la sortie s'y termine
  (probabilité 2^-54,6 en 512, 2^-32,4 en 1024). C'était déjà le cas avant ce
  changement.
- Nouveau helper, nouveau code hash : helper et vérifieur se déploient
  ensemble.

## [unreleased] — 2026-12-09 — Falcon-1024 sur le helper à copies valides en haut du mot — 845 839 → 767 605

### Measured
| | avant | après |
|---|---:|---:|
| `ZKNOX_falcon1024.verify`, KAT NIST 0 (`make bench`) | 845 839 | **767 605** (−9,2 %) |
| moyenne KAT 0..9 / maximum | 861 147 / 910 068 | **780 152** / 822 630 |
| hash-to-point + norme, KAT 0 (`make bench`) | 651 637 | 573 403 |
| une permutation, appel chaud (`test/profile1024.t.sol`) | 32 996 | 28 394 |
| `ZKNOX_falcon8.verify` (branche `exp/pq-verifier-gas`, entrée ci-dessous) | 447 047 | **405 629** |

179/179 tests, dont les 100 KAT NIST de chaque taille. `ZKNOX_falcon1024` se
lie au nouveau code hash du helper, `0x3e4c343b…925c2fc0` ; aucune autre ligne
du vérifieur ne change. Le helper, son générateur et ses contrôles sont dans
l'entrée suivante (fusion de `exp/pq-verifier-gas`) et dans ADR-015.

## [unreleased] — 2026-12-09 — helper Keccak-f[1600] : copies valides en haut du mot, tours planifiés, onze lanes résidentes — 447 047 → 405 629

### Measured
| | avant | après |
|---|---:|---:|
| une permutation, interface résidente (mini-EVM `check_keccak_helper.py`) | 32 829 | **28 227** (−14,0 %) |
| appel chaud mesuré par forge | 32 996 | 28 394 |
| `ZKNOX_falcon8.verify`, KAT NIST (`make bench`) | 447 047 | **405 629** (−9,3 %) |

158/158 tests, dont les 100 KAT NIST de Falcon-512 et la comparaison au helper
Fireblocks sur les deux interfaces. Helper de 23 062 octets (21 531 avant,
1 514 sous la limite EIP-170), code hash `0x3e4c343b…925c2fc0`, mêmes trois
interfaces (800, 801, éponge), lié par `ZKNOX_falcon8`. Seuls le helper et le
hash lié changent, aucune ligne du vérifieur.

Par étapes, sur le mini-EVM : 32 829 → 30 136 (rotations par `shl`,
re-réplication dans ρ) → 28 551 (tours planifiés, lanes échangées par SWAP,
cinq NOT par tour) → 28 227 (tour 0 lu dans le calldata, faisceau, motif de
complément). Par tour : 1 351 gas en moyenne avant, 1 090 pour un tour courant,
1 296 pour un tour qui re-réplique (sept), 1 102 pour le premier, 1 455 pour
le dernier.

### Copies valides en haut du mot (ADR-015)
- Un mot est valide sur les bits [lo, 256). `rotl r` devient `shl(r, X)` : lo
  monte de r, le haut du mot reste valide. Avant, `shr(64 − r, X)` faisait
  perdre une copie par rotation, et la rotation de θ (`shr(63, C)`) une copie
  entière, d'où une re-réplication des cinq mots θ à chaque tour.
- `shl(1, C)` ne coûte qu'un bit à θ. Un tour monte lo de 63 au plus (1 pour
  θ, 62 pour le plus grand décalage de ρ) : trois tours tiennent dans les 192
  bits sous la copie haute. Plus aucune re-réplication des mots θ.
- Aux tours 3, 6, …, 21, ρ reconstruit la lane depuis sa copie haute et la
  tourne dans la même multiplication, `mul(shr(192, X), REP4 << r)` : 14 gas
  au lieu de 6 pour le décalage seul, là où la re-réplication séparée en
  ajoutait 14. Sept tours de ce type est le minimum (trois tours d'écart au
  plus, le dernier au tour 21 au plus tôt). Le dernier tour re-réplique ses
  sorties, `mul(shr(192, X), REP4)` : les 25 mots rendus sont valides sur 256
  bits, l'interface ne change pas.
- Re-réplication : 4 480 gas par permutation avant, 1 792 maintenant.

### Tours planifiés (`PLAN=1`)
- Un tour est une suite d'actions (parité d'une colonne, mot θ, b d'une lane,
  sortie de χ avec son écriture). Chaque action est essayée dans tous les
  ordres de ses opérandes commutatifs. Un opérande à son dernier usage est
  consommé là où il est (au sommet, ou juste sous le résultat partiel), sinon
  monté par un SWAP ; il n'est plus copié puis dépilé. A* sur le contenu de la
  pile choisit la suite la moins chère, ligne par ligne, quatre plans partiels
  gardés après chaque ligne.
- Parités de colonne et mots θ sont entrelacés par le même planificateur.
- Le générateur met environ deux minutes (trois secondes avant).

### Onze lanes résidentes, sept échangées par un seul SWAP
- Une lane résidente écrite avant d'être lue (ligne y de χ traitée avant la
  ligne 2x + 3y, ou même ligne quand la sortie n'utilise pas le b de la lane)
  est échangée avec sa nouvelle valeur par un SWAP : l'ancienne valeur monte
  et devient aussitôt le b de sa ligne (mot θ, rotation), gardé sur la pile
  jusqu'à cette ligne. Coût par tour : un DUP (parité) et un SWAP, 6 gas,
  contre 11 pour une lane lue puis écrite (DUP, DUP, SWAP, POP) et 18 en
  mémoire.
- Lanes 14, 24, 7, 3, 13, 18, 19, 1, 22, 21, 15, de la plus profonde à la
  moins profonde : sept du premier type (14, 7, 3, 1, 15, 13, 21), quatre du
  second. Liste trouvée par recherche locale sur le coût planifié
  (`pythonref/search_keccak_layout.py`).
- Onze est le maximum : [11 lanes][5 mots θ][sortie] fait 17 mots, la portée
  de SWAP16. La case de la constante de réplication, qui n'est plus sur la
  pile, est celle de la onzième lane.
- Mémoire du helper : 25 mots au lieu de 35. Une lane en mémoire écrite avant
  d'être lue alterne entre son mot et le mot qu'une lane résidente laisse
  libre.

### χ à cinq NOT par tour, état jamais complémenté hors des tours
- Motif de complément {1, 7, 8, 14, 17, 22}, point fixe du tour : un NOT par
  ligne suffit quand la copie complémentée d'un b est partagée entre ses
  usages. Recherche exhaustive sur les 2²⁵ motifs avec ce décompte : six points
  fixes à cinq NOT, dont celui de XKCP ; l'ancien décompte, sans partage,
  donnait sept NOT au mieux.
- Le premier tour part de lanes en clair et arrive au motif (8 NOT, dont deux
  sur des mots θ), le dernier revient aux lanes en clair (10 NOT). Les douze
  NOT d'entrée et de sortie de l'interface résidente (180 gas avec leurs accès
  mémoire) disparaissent, et l'éponge garde un état en clair.

### Appel résident
- Le tour 0 de l'appel résident lit ses lanes dans le calldata : plus de
  CALLDATACOPY des 800 octets. Les deux autres interfaces entrent par un tour 0
  qui lit la mémoire et rejoignent le tour 1.
- Les lanes résidentes sont rangées du sommet vers le fond en fin de
  permutation (plus de SWAP).

### Contrôles (`pythonref/check_keccak_helper.py`)
- Mini-EVM : état nul, état tout à un, 25 états à un bit, 40 états aléatoires,
  sur les deux interfaces de permutation, puis les mêmes avec des bits
  aléatoires à la place de ceux qu'un décalage de rotation fait entrer ; quatre
  appels chaînés ; SHAKE256 contre hashlib sur 12 longueurs.
- `windows` : interprétation abstraite du bytecode des deux interfaces de
  permutation. Chaque mot est une constante, une lane répliquée valide sur
  [lo, 256) ou une lane propre de 64 bits ; la copie haute n'est lue que si
  lo ≤ 192 (190 au plus ici), et les 25 mots rendus sont valides sur 256 bits.
- `--rounds` : le fichier est la sortie du générateur ; sur le bytecode,
  chaque tour ne lit que les 25 lanes de son état et rend des lanes de degré 2
  au plus en leurs bits ; sur 2 000 états aléatoires, l'état après chacun des
  24 tours est celui de Keccak-f. Deux polynômes de degré 2 au plus qui
  diffèrent le font sur un quart des points au moins : un tour faux échappe à
  un état avec probabilité 3/4 au plus.
- Mutations du bytecode (décalage, AND/OR, NOT, profondeur de DUP, constante
  de tour, constante de réplication) : toutes détectées, dont une constante de
  tour altérée dans sa copie basse que seul `windows` refuse.

### Essayé, non retenu
- Douzième lane résidente : hors de portée de SWAP16 (voir plus haut).
- Autres ordres des lignes de χ : la recherche locale, arrêtée après 28
  minutes, en est à 971 gas pour les lignes et les parités avec l'ordre 43210
  (970 pour 01234) et à 994 avec 20413 (neuf lanes). Les 118 autres ordres
  n'ont pas été essayés.
- Faisceau de 8 ou 16 plans : même tour courant à 1 090 gas.
- Cadence de re-réplication de quatre tours (calcul, non mesuré) : en mêlant
  `shl(r)` et `shr(64 − r)` l'écart des déplacements de ρ ne descend pas sous
  54 bits par tour, et lire une copie ailleurs qu'en haut du mot coûte un
  masque de plus par lane.
- Sorties valides dans la seule copie haute, premier tour fusionné (calcul) :
  144 gas de moins par permutation, mais le sampler lit la copie basse ; il
  faudrait changer `ZKNOX_falcon_core8`.
- Parité de la colonne du tour suivant accumulée à l'écriture de χ (calcul) :
  même coût que la relecture.

### Reproduire
```
python3 pythonref/gen_keccak_helper.py > test/f1600_zknox.hex
python3 pythonref/check_keccak_helper.py test/f1600_zknox.hex
python3 pythonref/check_keccak_helper.py --rounds test/f1600_zknox.hex
PLAN=0 TOP=0 python3 pythonref/gen_keccak_helper.py     # helper du 2026-10-21, octet pour octet
```

## [unreleased] — 2026-10-21 — Falcon-1024 : sampler partagé avec Falcon-512, clé vérifiée dans le noyau, tableaux en calldata, outillage commun aux deux tailles — 857 185 → 845 839

### Measured
| | avant | après |
|---|---:|---:|
| `ZKNOX_falcon1024.verify`, KAT NIST 0 | 857 185 | **845 839** (−1,3 %) |
| moyenne KAT 0..9 / maximum | 872 493 / 921 414 | **861 147** / 910 068 |
| noyau Sub (128 mots, vérification de clé comprise) | 32 901 | 35 538 |
| `ZKNOX_falcon8.verify` (branche `exp/pq-verifier-gas`, entrée ci-dessous) | 506 459 | **447 047** |

179/179 tests, dont les 100 KAT NIST de chaque taille avec leur norme exacte.
Les permutations font maintenant 67 % du vérifieur Falcon-1024 (560 661 sur
832 065 dans son propre cadre d'appel) et 69 % de Falcon-512. Le gros de cette
livraison est côté Falcon-512 (−59 k, son sampler) : entrées suivantes, fusion
de la branche `exp/pq-verifier-gas`.

### Sampler partagé (`hashToPointNormS1c`, ADR-014)
Le sampler à seize candidats de Falcon-1024 (champs de 16 bits de bout en bout,
sans branche) prend `n` en paramètre, vit dans `ZKNOX_falcon_core8.sol` et
sert aussi Falcon-512 (dont il remplace le sampler à quatre candidats) ;
`hashToPointNormS1_1024` et `_keyOutOfRange*` disparaissent ;
`model_sampler.py` rejoue n = 512 et n = 1024.

### Analyse de bornes paramétrique (`sched.py`)
`sched1024.py` devient une instance de `sched.py`, l'analyse de bornes par
coefficient paramétrée en n (`sched512.py` est l'autre) ; le rejeu lane par
lane et les références scalaires passent dans `replay.py`, communs aux deux
tailles (`model_ntt1024.py`, `model_ntt8.py`, `gen_falcon_vectors.py`).

### Clé vérifiée dans le noyau
La vérification des champs de clé (< q) est faite dans le noyau
(`_f10ProdSub`), qui lit chaque mot de clé de toute façon (`badKey` en retour
de `falconProduct1024`, `falcon1024_norm` rend la norme maximale) : plus de
passe séparée (−4,5 k).

### Entrée du vérifieur
`verify` prend `s2` et `ntth` en `calldata` (ABI inchangée) et les copie en
mémoire par un `calldatacopy` chacun, là où le décodeur ABI d'un paramètre
`memory` copie mot à mot (−7,4 k).

### KAT et outillage communs
- `pythonref/gen_falcon_vectors.py n` remplace `gen_falcon1024_vectors.py` :
  les 100 KAT NIST de chaque taille décodés en entrées du vérifieur avec la
  norme exacte (`test/falcon1024_vectors.json` inchangé, `falcon512_vectors.json`
  nouveau) ; `jsref/check_falcon_kat.mjs n` re-vérifie les triplets avec noble
  (100/100 pour chaque taille).
- `pythonref/profile_evm.py` : profil gas par fonction et par opcode d'un
  appel `verify` exécuté dans py-evm (Cancun) sur la sortie de `forge build`,
  attribution par la source map lissée (la source map via-IR attribue les
  PUSH d'un littéral à la première fonction qui l'a utilisé) ; `--dump` imprime
  la séquence d'opcodes exécutée. `pythonref/kat_calldata.py` produit le
  calldata des KAT. Profil Falcon-1024 (KAT 0) : permutations 560 661,
  sampler 73 928, noyau 35 538, A0 24 168, B' 23 711, norme s2 23 581,
  A0' 20 610, B 19 785, A' 19 559, A 17 365.

## [unreleased] — 2026-10-21 — Falcon-1024 : noyau à un MUL et un MULMOD par mot, clé entrelacée — 901 861 → 857 185

### Measured
| | avant | après |
|---|---:|---:|
| `ZKNOX_falcon1024.verify`, KAT NIST 0 | 901 861 | **857 185** (−5,0 %) |
| moyenne KAT 0..9 / maximum | 917 169 / 966 090 | **872 493** / 921 414 |
| produit s1, appel externe | 237 251 | 192 572 |
| cœur, moyenne KAT 0..9 (`test/profile1024.t.sol`) | 888 004 | 843 328 |
| dont produit / noyau Sub (128 mots) | 206 641 / 77 577 | **161 965** / **32 901** |

174/174 tests. Le même noyau, et le découpage en sous-anneaux d'ADR-012,
sont portés sur Falcon-512 sur la branche `exp/pq-verifier-gas` (583 504 →
506 459, entrée « produit dans les sous-anneaux » ci-dessous).

### Noyau à un MUL et un MULMOD par mot (ADR-013)
Les huit produits du mot par un champ de clé, accumulés décalés de j lanes
avec un accumulateur de repli (15 MUL, 14 décalages, 14 additions, 15
extractions de champ), sont remplacés par le produit 512 bits du mot W par les
huit champs de clé posés sur des lanes de 32 bits K : `lo = mul(W, K)` est
l'accumulateur (lane k = les produits avec m + j = k), le mot haut est le repli
(lane k = les produits avec m + j = k + 8), obtenu par
`hi = mulmod(W, K, 2²⁵⁶ − 1) − lo − [mm < lo]` (l'identité de mulDiv). Les
lanes restent séparées parce que chaque somme de huit produits < 2q·q tient
dans 32 bits — la même condition que l'accumulateur d'avant, vérifiée par les
modèles qui comparent les lanes de lo et hi aux sommes par lane. Puis
REDC(hi) × ζ_w R + lo, REDC (l'analyse de bornes n'a pas besoin de Barrett
après). 605 → 257 gas par mot, deux mots par itération.

### Format de clé
Pour que les champs de clé tombent directement sur des lanes de 32 bits, le
mot u de `ntth` porte les deux résidus 2u et 2u + 1 entrelacés : le champ
2j + s est le coefficient j du résidu 2u + s (champs pairs = lanes du mot 2u,
impairs = mot 2u + 1 : un `and` ou un `shr` + `and`). La clé Falcon-1024
change donc d'ordre de champs (`model_ntt1024.pack_key`, vecteurs régénérés) ;
`test/falcon1024.t.sol` : `_completeKey` lit la forme entrelacée.

## [unreleased] — 2026-10-21 — sampler sans branche, absorption par mots, helper à dix lanes résidentes — 943 160 → 901 861

### Measured
| | avant | après |
|---|---:|---:|
| `ZKNOX_falcon1024.verify`, KAT NIST 0 (`make bench`) | 943 160 | **901 861** |
| moyenne KAT 0..9 / maximum | 951 401 / 1 004 013 | **917 169** / 966 090 |
| hash-to-point + norme, moyenne KAT 0..9 (`test/profile1024.t.sol`) | 691 729 | 657 653 |
| boucle des groupes du sampler, KAT 0 (sonde, hors permutations) | 110 952 | ~76 000 |
| absorption d'un bloc, glue hors permutation | ~5 100 | ~2 700 |
| une permutation, interface résidente (mini-EVM / appel chaud forge) | 33 015 / 33 182 | **32 829** / 32 996 |

173/173 tests (174 avec le test de clé hors plage). Helper de 21 531 octets,
code hash `0xcb38a39a…dfcf5e89`.

### Sampler (`hashToPointNormS1_1024`)
Plus aucun chemin scalaire : les champs rejetés sont retirés un par un dans une
boucle (le plus bas d'abord, les bits de test restants redescendent avec les
champs), quel que soit leur nombre ; le dernier groupe compte seulement les
sorties qui restent (champs au-delà masqués). Les groupes à trois rejets ou plus
(~10 % sur le KAT 0) passaient par la boucle candidat par candidat, qui coûtait
~1,9 k contre ~0,9 k en SWAR ; les aiguillages via-IR coûtaient aussi.
Une seule réduction au lieu de deux : −3q conditionnel sur t (t < 5q, seuil
au-dessus de 2¹⁵ : bit 15 et bas de champ), puis t' + c_i < 5q réduit par
l'estimation du quotient. Les quatre lanes d'un groupe sont prises chacune dans
la copie déjà à sa position (les mots d'état portent quatre copies) : plus de
décalages. `model_sampler1024.py` rejoue 0 à 16 rejets et les groupes qui
débordent la 1 024ᵉ sortie, avec des déchets dans les champs non comptés de s1.

### Absorption (`_absorbResident`, dans `ZKNOX_falcon_core8.sol`, partagée avec Falcon-512)
Le tampon rembourré (0x1f, 0x80) est construit une fois (mcopy du sel et du
message), et chaque bloc est absorbé par mots de 32 octets : une inversion
d'octets pour quatre lanes au lieu d'une par lane (17 → 5).

### Helper (`gen_keccak_helper.py`)
- Dix lanes résidentes (lanes 21, 0, 9, 13, 18, 19, 20, 22, 23, 24, de la plus
  profonde à la moins profonde) : le masque 64 bits de la re-réplication est un
  PUSH8 (même gas qu'un DUP), ce qui libère la case de pile de la dixième lane ;
  onze est hors budget (aucune lane lisible à la profondeur 11).
- Les cinq lanes en mémoire que ρπ lit avant que χ ne les écrive sont mises à
  jour en place ; seules les dix autres alternent entre les deux tampons, et la
  mémoire du helper passe de 1 600 à 1 120 octets (−47 gas d'expansion par appel).

## [unreleased] — 2026-10-21 — Falcon-1024 : produit dans les sous-anneaux X⁸ − ζ_w, plus de couches intra-mot — 1 057 215 → 943 160

### Measured
| | avant | après |
|---|---:|---:|
| `ZKNOX_falcon1024.verify`, KAT NIST 0 | 1 057 215 | **943 160** (−10,8 %) |
| moyenne KAT 0..9 / maximum | 1 065 456 / 1 118 116 | **951 401** / 1 004 013 |
| produit s1, appel externe | 359 087 | 237 911 |
| cœur, moyenne KAT 0..9 (`test/profile1024.t.sol`) | 1 042 779 | 922 089 |
| dont produit | 327 342 | **206 650** |
| noyau par mot : W (t = 4, 2, 1, pointwise, t = 1, 2, 4) → Sub | 198 406 | **77 577** |

173/173 tests, dont les 100 KAT NIST de Falcon-1024 avec la clé dans sa nouvelle
forme, le produit contre `falconINTT1024(falconNTT1024(s2) ∘ NTT(h))` (la clé
complétée par les trois couches intra-mot dans le test) en fuzz, et le rejet
d'une clé à champ ≥ q.

### Le produit (ADR-012)
Après les sept couches alignées (t = 512 … 8), le mot w est le résidu de s2
modulo X⁸ − ζ_w ; la clé est donnée dans la même forme (`ntth` = ces sept
couches appliquées à h, `model_ntt1024.ref_fw7`), et chaque mot est multiplié
dans son sous-anneau (`_f10ProdSub`) :
- un Barrett met les lanes sous 1,5q ; les huit produits SWAR du mot par un
  champ de clé (< q) sont accumulés décalés de j lanes (`shl(32j)`), les lanes
  qui sortent en haut vont dans un accumulateur de repli (`shr(32(8 − j))`) ;
  REDC du repli, × ζ_w R (table de 128 constantes à la suite des twiddles),
  somme, REDC : 15 MUL par mot au lieu de 40, et presque pas de surcoût via-IR
  (605 gas par mot pour ~175 opcodes) ;
- la dernière couche inverse replie 128⁻¹ (sept couches) et le R⁻¹ du noyau
  (`CNR`, `DNR` recalculés) ;
- `sched1024.py` : étape « sub » de l'analyse de bornes (sortie ≤ 2,95q),
  recherche de l'inverse relancée depuis t = 8 (Barrett des sommes à t = 32 et
  t = 256 conservés, repli ≤ 1,254q < 2q) ; `model_ntt1024.py` vérifie
  ζ_w = ±ψ_rev[64 + w/2] et rejoue le noyau SWAR (bornes des accumulateurs
  assertées) contre INTT(NTT(s2) ∘ NTT(h)).

### Format de clé
`ntth` change : forme partielle (sept couches) au lieu du domaine NTT complet,
champs canoniques exigés (`_keyOutOfRange1024`, norme maximale sinon).
`gen_falcon1024_vectors.py` produit la nouvelle forme, les cas aléatoires ont
des clés < q ; `test/falcon1024_vectors.json` régénéré.

### Non fait ici
- Falcon-512 (`gen_ntt8.py`, `ZKNOX_falcon8`) : même découpage, fait sur la
  branche `exp/pq-verifier-gas` (entrée « produit dans les sous-anneaux »).

## [unreleased] — 2026-10-21 — sampler Falcon-1024 à seize candidats sur champs de 16 bits, produit en forme compacte

### Measured
| | avant | après |
|---|---:|---:|
| `ZKNOX_falcon1024.verify`, KAT NIST 0 | 1 067 038 | **1 057 215** |
| moyenne KAT 0..9 / maximum | 1 082 370 / 1 137 076 | **1 065 456** / 1 118 116 |
| hash-to-point + norme (`make bench`, KAT 0) | 719 751 | 692 989 |
| produit s1, appel externe | 360 881 | 359 087 |
| cœur, moyenne KAT 0..9 (`test/profile1024.t.sol`) | 1 059 749 | 1 042 779 |
| dont hash-to-point + norme | 716 102 | 691 728 |
| dont produit (A0' 13 447 → 20 213, regroupement compris) | 319 937 | 327 342 |
| `falconNTT1024` / `falconINTT1024` | 202 665 / 208 724 | 198 441 / 204 500 |

Les deux lignes se lisent avec le helper de l'entrée suivante ; depuis
l'origine de la branche (1 185 222) le verify KAT 0 perd 10,8 %. 173/173 tests.

### Sampler (`hashToPointNormS1_1024`)
Seize candidats par groupe (quatre lanes d'état), et tout reste sur des champs
de 16 bits : plus de dépliage vers des lanes de 32 bits ni de 17ᵉ lane à part.
- Rejets : zéro, un ou deux par groupe en SWAR (92,5 % des groupes), le champ
  rejeté retiré par les deux masques tirés de son bit de test ; trois ou plus,
  candidat par candidat.
- t mod q sans Barrett : q = 3·2¹² + 1, donc ⌊(⌊t/4096⌋ + 1)/3⌋ − [t ≥ 8192]
  vaut le quotient ou le quotient moins un, jamais plus ; t moins ce multiple
  de q est < 2q, un −q conditionnel finit. La même réduction s'applique à la
  somme t' + c_i < 3q.
- Les seize carrés sont sommés par deux multiplications (champs pairs contre
  champs impairs renversés et réciproquement, huit produits < 2²⁶ par coefficient
  de 32 bits).
- Les 17 lanes d'un bloc ne sont pas un multiple de quatre : les lanes restantes
  (une à trois) sont copiées devant l'état (`uint256[28]`, l'état à +96) et le
  bloc suivant y commence son premier groupe ; sur quatre blocs, 17 groupes.
- `pythonref/model_sampler1024.py` : rejeu 256 bits du chemin groupé contre la
  définition scalaire (20 000 groupes, bords de q, 2q, 6144/6145, déchets dans
  les champs non comptés) et du planning par blocs avec lanes reportées (40
  hash-to-point complets contre `hashlib.shake_256`).

### Produit (`falconProduct1024`)
Sortie en forme compacte (64 mots, ordre des coefficients), chaque champ valant
2q − x avec x < 2q congru à s1_i (x ≤ 19 540, borne du planning) ; plus de
−6144 ni de biais 3q. La dernière couche inverse regroupe deux mots de lanes par
mot de sortie. Le regroupement 8 lanes → 8 champs se fait en trois étapes de
cinq opcodes (`and(or(x, shr(k, x)), masque)`) au lieu de six, ce qui vaut
aussi pour les sorties canoniques de `falconNTT1024` et `falconINTT1024`
(−4 k chacune). `sched1024.py` : la borne de sortie du repli est 2q − 1 ;
`model_ntt1024.py` vérifie lanes < 2q et congruence.

### Tests
`test/falcon1024.t.sol` : le fuzz différentiel du sampler construit le même s1
(x < 2q, bords q, 2q − 1, 6144/6145) sous les deux formes, compacte pour le
nouveau sampler et lanes 3q + 6144 − x pour la référence à quatre candidats
conservée dans le test ; `_checkProduct` lit la forme compacte.

### Essayé, non retenu
- Conserver 3q + 6144 − s1 en lanes de 32 bits et déplier les candidats : c'est
  le dépliage (18 opcodes et six constantes par huit candidats) que le passage
  aux champs de 16 bits supprime.
- Sortie canonique q − s1 (un −q conditionnel dans la dernière couche du
  produit, 128 mots) : plus cher que la réduction de la somme < 3q dans le
  sampler (69 groupes).

## [unreleased] — 2026-10-21 — helper Keccak-f[1600] : rotations en deux opcodes, neuf lanes résidentes sur la pile — 39 967 → 33 015 par permutation

### Measured
| | avant | après |
|---|---:|---:|
| une permutation, interface résidente (mini-EVM `check_keccak_helper.py`) | 39 967 | **33 015** (−17,4 %) |
| une permutation, interface propre (800 octets) | 40 948 | 33 992 |
| SHAKE256 de 832 octets par l'entrée éponge (7 permutations) | 286 042 | 238 037 |
| appel chaud mesuré par forge (`test/profile1024.t.sol`) | 40 134 | 33 182 |
| `ZKNOX_falcon1024.verify`, KAT NIST 0 | 1 185 222 | **1 067 038** |
| moyenne KAT 0..9 / maximum | 1 204 726 / 1 269 164 | 1 082 370 / 1 137 076 |

Helper de 19 200 octets (23 846 avant), code hash
`0x5fc0b50a…95f5345c`, mêmes trois interfaces (800, 801, éponge) ; `ZKNOX_falcon8`
et `ZKNOX_falcon1024` lient le nouveau hash. 173/173 tests, dont la comparaison
du helper à l'original Fireblocks sur les deux interfaces et les 100 KAT NIST
de Falcon-1024.

### Le générateur (`pythonref/gen_keccak_helper.py`)
Par tour, de 1 665 à 1 350 gas, tout mesuré sur le mini-EVM :
- **ρ en deux opcodes.** `shr(64 − r, X)` seul donne la rotation dans les
  copies 0..2 (la copie 3 ne garde que les r bits bas de la rotation) : la
  copie perdue par tour est la même qu'avec `shr(64, shl(r, X))`, les deux
  opcodes de plus ne servaient à rien. −174 gas par tour (29 rotations), le
  suivi des copies valides est inchangé (lanes re-répliquées tous les trois
  tours, mots θ à chaque tour).
- **Neuf lanes sur la pile.** Une lane (x, y) est lue par ρπ dans la ligne
  2x + 3y mod 5 et récrite dans la ligne y ; quand la lecture précède l'écriture
  (diagonale x + y ≡ 0, et toute la ligne y = 4), une seule case de pile suffit :
  la lane y est lue par DUP (un SWAP éparpillerait les lanes de la ligne) et la
  nouvelle valeur prend la place de l'ancienne quand χ la produit (SWAP, POP).
  Plus de MLOAD en θ et en ρπ ni de MSTORE pour ces lanes. La pile est
  `[ret][neuf lanes][K64][KREP][mots θ][lanes de la ligne]` : les constantes de
  réplication restent à portée de DUP pendant tout le corps, et K64 est poussé à
  nouveau (même gas, PUSH8) les rares fois où il ne l'est plus. Le budget de
  profondeur limite à neuf lanes ; les cases peu profondes vont aux lanes lues
  tard dans une ligne (lanes de la ligne 4, lues en b₄), la plus profonde à la
  lane 21, lue dans la dernière ligne une fois les mots θ consommés.
- **Mots θ consommés** par SWAP dans la dernière ligne (plus de cinq POP).
- **Ordres cherchés.** L'ordre des cinq mots θ, l'ordre de construction des
  lanes d'une ligne et l'ordre des cinq sorties de χ sont choisis parmi toutes
  les permutations pour l'émission la moins chère (les DUP, SWAP et POP
  dépendent de la disposition), une fois par sorte de tour et de ligne, puis
  réutilisés (le code d'un tour ne dépend que de la parité des tampons et de la
  re-réplication).
- État en mémoire à l'offset 0 (plus de mémoire vide devant lui, −85 gas
  d'expansion par appel).
Les options d'avant restent accessibles (`RHO2=0`, `RES=0`, `RESL=…`,
`CHI`, `RP`, `DORD`).

### Essayé, non retenu
- Lire les lanes résidentes par SWAP : les lanes de la ligne s'éparpillent, χ
  duplique davantage et les restes se dépilent par SWAP ; 36 244 contre 35 791
  sans lanes résidentes.
- La rotation complète (sept opcodes) pour les mots θ : avec la copie 3 partielle
  que laisse `shr(64 − r)`, le OR de la rotation complète ramène des déchets dans
  la copie 2 ; les mots θ gardent donc `shr(63)` et une re-réplication.
- Dix lanes résidentes : la case de profondeur 10 n'est atteignable par aucune
  lane (DUP16 depuis les lectures de la dernière ligne).
- Un motif de complément de lanes sans lane de rate (pour supprimer les douze
  NOT d'entrée et de sortie de l'interface résidente) : recherche exhaustive
  sur les 2²⁵ motifs, aucun point fixe à 7 NOT hors des lanes 0..16, les motifs
  à 9 NOT coûtent plus que les 180 gas qu'ils épargneraient par appel.

## [unreleased] — 2026-10-21 — sampler à seize candidats, analyse de bornes exacte, clé vérifiée dans le noyau, tableaux en calldata, KAT NIST sur `ZKNOX_falcon8` — 506 459 → 447 047

### Measured
| | avant | après |
|---|---:|---:|
| `ZKNOX_falcon8.verify`, KAT NIST (`make bench`) | 506 459 | **447 047** (−11,7 %) |
| dont sampler (`hashToPointNormS1c`, profil py-evm) | 91 004 | **37 293** |
| dont produit (A, B, Sub, B', A') | 75 855 | 76 073 |

158/158 tests, dont les 100 KAT NIST de Falcon-512 avec leur norme exacte.
Les permutations font maintenant 69 % du vérifieur (296 829 sur 432 476 dans
son propre cadre d'appel). Depuis `ZKNOX_falcon_fused` (726 912) : −38,5 %.

### Sampler (`hashToPointNormS1c`, ADR-014)
Le sampler à seize candidats de Falcon-1024 (champs de 16 bits de bout en bout,
sans branche : rejets retirés par masques, t mod q par l'estimation du
quotient ⌊(⌊t/4096⌋ + 1)/3⌋ − [t ≥ 8192] et un −q conditionnel, repli en
|centré|, seize carrés sommés par deux multiplications, lanes restantes d'un
bloc copiées devant l'état) prend `n` en paramètre et remplace celui de
Falcon-512, qui testait quatre candidats à la fois avec un `switch` par groupe
et quatre `mod` par groupe : 178 gas par candidat contre 72. Il prend s1 en
forme compacte (champs 2q − x, x < 2q). `model_sampler.py` rejoue n = 512 et
n = 1024 (0 à 16 rejets, groupes qui débordent la nᵉ sortie, planning par
blocs avec lanes reportées) contre la définition scalaire.

### Produit en forme compacte, bornes exactes (`gen_ntt8.py`)
- `falconProduct8` rend 32 mots compacts (champs 2q − x, x < 2q), le format du
  sampler : la dernière couche replie les lanes en champs de 16 bits (gather,
  demi-mot OR-é dans le mot de sortie).
- Les biais et les réductions viennent de l'analyse de bornes par coefficient
  avec le twiddle réel de chaque papillon (`sched.py`, paramétrée en n ;
  `sched512.py` en est l'instance, `python3 pythonref/sched512.py --search`
  relance le placement) : aller 2q,2q,2q,3q,3q,3q ; retour 3q, 6q, 12q
  (Barrett des sommes), 6q, 9q (Barrett), repli 2q, sortie ≤ 1,435q. Avant :
  −4q conditionnel sur les sommes des cinq couches, et un Barrett après le
  noyau ; le noyau sort à ≤ 2,855q sans. `model_ntt8.py` rejoue le schéma lane
  par lane avec `replay.py` (références scalaires et rejeu communs aux deux
  tailles).
- La vérification des champs de clé (< q) est faite dans le noyau, qui lit
  chaque mot de clé de toute façon (`badKey` en retour de `falconProduct8`,
  `falcon_norm8` rend la norme maximale) : plus de passe séparée (−2,3 k).

### Entrée du vérifieur
`verify` prend `s2` et `ntth` en `calldata` (ABI inchangée) et les copie en
mémoire par un `calldatacopy` chacun, là où le décodeur ABI d'un paramètre
`memory` copie mot à mot (−3,6 k).

### KAT NIST
Les 100 vecteurs KAT round 3 de Falcon-512 (`test/falcon512-KAT.rsp`, déjà
dans le dépôt mais joués seulement sur le vérifieur de référence, et sur dix
vecteurs) passent par `ZKNOX_falcon8.verify` avec leur norme exacte
(`falcon_norm8`, nouvelle) : `pythonref/gen_falcon_vectors.py 512` écrit
`test/falcon512_vectors.json` (KAT décodés en entrées du vérifieur, clé en
forme partielle entrelacée, plus 12 cas aléatoires avec la norme du modèle
scalaire) ; noble (`falcon512.verify`) re-vérifie les triplets, 100/100.

### Outillage
- `pythonref/profile_evm.py` : profil gas par fonction et par opcode d'un
  appel `verify` exécuté dans py-evm (Cancun) sur la sortie de `forge build`,
  attribution par la source map lissée (la source map via-IR attribue les
  PUSH d'un littéral à la première fonction qui l'a utilisé) ; `--dump` imprime
  la séquence d'opcodes exécutée. `pythonref/kat_calldata.py` produit le
  calldata des KAT.
- `test/ntt8.t.sol` : fuzz contre `INTT(NTT(s2) ∘ NTT(h))`, champs de clé ≥ q
  signalés ; `test/falcon8.t.sol` : sampler contre la norme scalaire sur tout
  le domaine de s1 et toutes les longueurs de message, KAT altérés.

## [unreleased] — 2026-10-21 — produit dans les sous-anneaux X⁸ − ζ_w, noyau à un MUL et un MULMOD par mot, clé en forme partielle entrelacée — 583 504 → 506 459

### Measured
| | avant | après |
|---|---:|---:|
| `ZKNOX_falcon8.verify`, KAT NIST (`make bench`) | 583 504 | **506 459** (−13,2 %) |
| `falconProduct8` (`test/ntt8.t.sol`) | 160 066 | **79 793** |

153/153 tests. En deux temps : le découpage en sous-anneaux seul donne 528 802
(noyau à huit MUL : −54 702), le noyau mul/mulmod −22 343 de plus.

### Le produit dans les sous-anneaux (ADR-013, `gen_ntt8.py`)
Après les six couches alignées (t = 256 … 8), le mot w est le résidu de s2
modulo X⁸ − ζ_w (ζ_{2u} = ψ_rev[32 + u], ζ_{2u+1} = −ζ_{2u}) ; la clé est
donnée dans la même forme et chaque mot est multiplié dans son sous-anneau
(`_fw8Sub`) : plus de couches intra-mot (t = 4, 2, 1 aller et retour) ni de
pointwise. La dernière couche inverse replie 64⁻¹ (six couches) et le R⁻¹ du
noyau (sommes × 10924 = 1024R, différences × 8850 = inv[1]·1024R). Sortie
inchangée (lanes 3q + 6144 − s1_i), sampler inchangé. `model_ntt8.py` :
`ref_fw6`, `ref_inv6`, `subring_key`, `pack_key`, noyau rejoué mot par mot
avec les bornes des lanes assertées (pire cas statique : huit produits
< 2q·q par lane, deux REDC locales, entrée Barrett < 2²³), produits contre
INTT(NTT(a) ∘ NTT(h)).

### Noyau à un MUL et un MULMOD par mot
Les huit produits du mot par un champ de clé, accumulés décalés de j lanes
avec un accumulateur de repli (15 MUL, 14 décalages, 14 additions, 15
extractions de champ), sont remplacés par le produit 512 bits du mot W par les
huit champs de clé posés sur des lanes de 32 bits K : `lo = mul(W, K)` est
l'accumulateur (lane k = les produits avec m + j = k), le mot haut est le repli
(lane k = les produits avec m + j = k + 8), obtenu par
`hi = mulmod(W, K, 2²⁵⁶ − 1) − lo − [mm < lo]` (l'identité de mulDiv). Les
lanes restent séparées parce que chaque somme de huit produits < 2q·q tient
dans 32 bits — la même condition que l'accumulateur d'avant, vérifiée par le
modèle qui compare les lanes de lo et hi aux sommes par lane. Puis
REDC(hi) × ζ_w R + lo, REDC, Barrett. 605 → 257 gas par mot, deux mots par
itération.

### Format de clé
Pour que les champs de clé tombent directement sur des lanes de 32 bits, le
mot u de `ntth` porte les deux résidus 2u et 2u + 1 entrelacés : le champ
2j + s est le coefficient j du résidu 2u + s (champs pairs = lanes du mot 2u,
impairs = mot 2u + 1 : un `and` ou un `shr` + `and`). `ntth` passe donc du
domaine NTT complet à cette forme partielle, champs canoniques exigés
(`_keyOutOfRange8`, `verify` rend faux sinon ; une clé en domaine NTT complet
n'est plus acceptée). Clé KAT recalculée (`pkcSub` dans `test/falcon8.t.sol`
et `test/Benchmarks.t.sol`, `pack_key(subring_key(h))` de `model_ntt8.py`).

### Tests
- `test/ntt8.t.sol` : `falconProduct8(s2, sub6(h))` contre
  `INTT(NTT(s2) ∘ NTT(h))` des transformées packées, `sub6` = les six couches
  alignées en scalaire à partir de ψ = 49 (ψ_rev[i] = ψ^brv9(i)), packées dans
  la forme entrelacée ; fuzz.
- `test/falcon8.t.sol` : KAT avec `pkcSub`, décision de `falcon_core8` contre
  `falcon_core` (clé complète) sur entrées aléatoires, rejet d'un champ de clé
  ≥ q, la clé en domaine complet refusée.
- `test/Benchmarks.t.sol` : les 32 slots de `pkcSub` sont chauffés avant la
  mesure du vérifieur à huit lanes, comme ceux de `pkc` le sont par les
  vérifieurs mesurés avant lui (sinon +64 000 de SLOAD froids dans la mesure).

## [unreleased] — 2026-10-21 — helper Keccak-f[1600] : rotations en deux opcodes, dix lanes résidentes sur la pile, absorption par mots — 650 210 → 583 504

### Measured
| | avant | après |
|---|---:|---:|
| une permutation, interface résidente (mini-EVM `check_keccak_helper.py`) | 39 967 | **32 829** (−17,9 %) |
| appel chaud mesuré par forge | 40 134 | 32 996 |
| `ZKNOX_falcon8.verify`, KAT NIST (`make bench`) | 650 210 | **583 504** (−10,3 %) |

Helper de 21 531 octets (23 846 avant), code hash `0xcb38a39a…dfcf5e89`,
mêmes trois interfaces (800, 801, éponge), lié par `ZKNOX_falcon8` ;
comparaison à l'original Fireblocks sur les deux interfaces inchangée.
(Développé sur la branche `exp/falcon1024`, où les dix-sept permutations de
Falcon-1024 pèsent plus encore ; les figures Falcon-1024 sont dans sa
version de ce fichier.)

### Le générateur (`pythonref/gen_keccak_helper.py`)
Par tour, de 1 665 à 1 350 gas, tout mesuré sur le mini-EVM :
- **ρ en deux opcodes.** `shr(64 − r, X)` seul donne la rotation dans les
  copies 0..2 (la copie 3 ne garde que les r bits bas de la rotation) : la
  copie perdue par tour est la même qu'avec `shr(64, shl(r, X))`, les deux
  opcodes de plus ne servaient à rien. −174 gas par tour (29 rotations), le
  suivi des copies valides est inchangé (lanes re-répliquées tous les trois
  tours, mots θ à chaque tour).
- **Dix lanes sur la pile.** Une lane (x, y) est lue par ρπ dans la ligne
  2x + 3y mod 5 et récrite dans la ligne y ; quand la lecture précède l'écriture
  (diagonale x + y ≡ 0, et toute la ligne y = 4), une seule case de pile suffit :
  la lane y est lue par DUP (un SWAP éparpillerait les lanes de la ligne) et la
  nouvelle valeur prend la place de l'ancienne quand χ la produit (SWAP, POP).
  Plus de MLOAD en θ et en ρπ ni de MSTORE pour ces lanes. Le masque 64 bits
  de la re-réplication est un PUSH8 (même gas qu'un DUP), ce qui libère la
  case de pile de la dixième lane (lanes 21, 0, 9, 13, 18, 19, 20, 22, 23, 24,
  de la plus profonde à la moins profonde) ; onze est hors budget.
- **Cinq lanes mises à jour en place.** Les cinq lanes en mémoire que ρπ lit
  avant que χ ne les écrive n'alternent plus entre les deux tampons ; seules
  les dix autres le font, et la mémoire du helper passe de 1 600 à 1 120
  octets.
- **Mots θ consommés** par SWAP dans la dernière ligne (plus de cinq POP).
- **Ordres cherchés.** L'ordre des cinq mots θ, l'ordre de construction des
  lanes d'une ligne et l'ordre des cinq sorties de χ sont choisis parmi toutes
  les permutations pour l'émission la moins chère (les DUP, SWAP et POP
  dépendent de la disposition), une fois par sorte de tour et de ligne.
- État en mémoire à l'offset 0.
Les options d'avant restent accessibles (`RHO2=0`, `RES=0`, `RESL=…`,
`CHI`, `RP`, `DORD`).

### Absorption (`_absorbResident`)
Le tampon rembourré (0x1f, 0x80) est construit une fois (mcopy du sel et du
message), et chaque bloc est absorbé par mots de 32 octets : une inversion
d'octets pour quatre lanes au lieu d'une par lane (17 → 5). Signature
`_absorbResident(st, salt, message, helper)`.

### Essayé, non retenu
- Lire les lanes résidentes par SWAP : les lanes de la ligne s'éparpillent, χ
  duplique davantage et les restes se dépilent par SWAP.
- La rotation complète (sept opcodes) pour les mots θ : avec la copie 3 partielle
  que laisse `shr(64 − r)`, le OR de la rotation complète ramène des déchets dans
  la copie 2 ; les mots θ gardent donc `shr(63)` et une re-réplication.
- Un motif de complément de lanes sans lane de rate (pour supprimer les douze
  NOT d'entrée et de sortie de l'interface résidente) : recherche exhaustive
  sur les 2²⁵ motifs, aucun point fixe à 7 NOT hors des lanes 0..16, les motifs
  à 9 NOT coûtent plus que les 180 gas qu'ils épargneraient par appel.

## [unreleased] — 2026-09-16 — `make bench` : Falcon-1024

`test/Benchmarks.t.sol` mesure aussi Falcon-1024 sur les KAT NIST de
`test/falcon1024_vectors.json`, les parties derrière des appels externes
(`Bench1024Parts`, mémoire fraîche, décodage ABI compris) :

| | gas |
|---|---:|
| Verify NIST-1024 8-LANE, KAT 0 / moyenne KAT 0..9 | 1 185 222 / 1 204 726 |
| NTT 1024 / iNTT 1024 | 202 665 / 208 724 |
| norme s2 | 33 562 |
| produit s1 | 361 467 |
| HashToPoint + norme | 837 935 |

## [unreleased] — 2026-09-16 — Falcon-1024 : bornes exactes par coefficient, sampler à huit candidats — 1 254 638 → 1 185 270

### Measured
| | avant | après |
|---|---:|---:|
| `ZKNOX_falcon1024.verify`, KAT NIST 0 | 1 254 638 | **1 185 270** (−5,5 %) |
| moyenne KAT 0..9 / maximum | 1 274 081 / 1 336 599 | **1 204 774** / 1 269 164 |
| cœur, moyenne KAT 0..9 (`test/profile1024.t.sol`) | 1 251 411 | 1 182 104 |
| dont produit fusionné | 334 961 | 319 937 |
| dont hash-to-point + norme (permutations comprises) | 892 741 | 838 457 |
| `falconINTT1024` | 207 756 | 193 580 |
| `falconNTT1024` | 182 550 | 182 550 |

Les ~17,7 permutations (~710 k, 40 134 l'appel chaud) ne bougent pas : hors
permutations, le vérifieur passe de ~544 k à ~475 k (−12,7 %). 171/171 tests.

### Produit : planning exact (`pythonref/sched1024.py`)
L'analyse uniforme (une borne par couche, twiddle q − 1) surestimait la
croissance : la lane basse d'un papillon CT reçoit t, pas le biais. Les bornes
sont maintenant suivies par coefficient avec le twiddle réel de chaque papillon,
et une recherche par séparation-évaluation place les réductions au coût minimal
(Barrett de tous les mots = 128 opérations-mots, sommes d'une couche alignée =
64) :
- produit : Barrett avant t = 1 seulement dans l'aller (biais 5q et 6q à t = 4
  et t = 2 depuis 20q), Barrett avant l'inverse t = 4, sommes réduites à t = 32
  et t = 256, plus aucun −4q conditionnel ; 768 → 384 opérations-mots, dernière
  couche à biais 2q, s1 ≤ 19 540 ;
- INTT autonome : sommes réduites à t = 8 et t = 64 (384 → 128) ;
- NTT autonome : même nombre de Barrett qu'avant, biais différents.
Les réductions des passes B' et A' sont des Barrett (M = 21) sur les sommes, en
instructions séparées. Le produit a ses propres passes B'/A'
(`_f10ProdInvB`, `_f10ProdInvA`), les biais n'étant pas ceux de l'INTT.
`model_ntt1024.py` rejoue les trois plannings sur des valeurs concrètes et
vérifie chaque lane contre sa borne après chaque étape.

### Sampler : huit candidats par groupe
Deux lanes d'état à la fois. Avec au plus un rejet (91,5 % des paires), le
champ rejeté est retiré par deux masques tirés de son bit de test ; avec
exactement deux (7,4 %), deux retraits successifs. Les candidats sont dépliés en
lanes de 32 bits et ajoutés aux huit lanes de s1 en un add, 6144 est retiré par
lane, puis Barrett SWAR (M = 1365, s = 24, reste < 2q), −q conditionnel,
repli en |centré|, masque des emplacements inutilisés, et la somme des huit
carrés est le coefficient central de x · renverse(x). La 17ᵉ lane de chaque bloc
passe par le même corps à quatre candidats. Aucun Barrett exact ne tient dans
une lane de 32 bits sur la plage x < 2¹⁷ (recherche exhaustive), d'où le −q.
Référence : l'ancien sampler, gardé dans `test/falcon1024.t.sol`, en fuzz
différentiel (s1 arbitraire < 3q, nul, saturé ; messages de 0 à 299 octets) ;
`pythonref/model_sampler1024.py` rejoue les chemins groupés en 256 bits, lanes
non comptées aléatoires.

### Essayé, non retenu
- A0 déroulé dans A et A0' dans A' (une boucle de 8 itérations sur les deux
  blocs, comme la passe A de Falcon-512) : 41 171 → 50 771 et 33 006 → 40 884,
  le corps de boucle géant dégrade le placement de pile via-IR.
- Noyau intra-mot coupé en deux boucles (aller + produit, puis inverse) :
  198 406 → 208 035.
- Masques `and(shr(240, …), 0xffff)` retirés des lectures de twiddles : 0 gas,
  l'optimiseur les éliminait déjà (gardé pour la lisibilité).

## [unreleased] — 2026-09-16 — vérifieur Falcon-1024 (`ZKNOX_falcon1024`)

### Measured
| | gas |
|---|---:|
| `ZKNOX_falcon1024.verify`, KAT NIST 0 | **1 254 638** |
| moyenne KAT 0..9 / maximum | 1 274 081 / 1 336 599 |
| `falconProduct1024` seul, appel externe (ABI compris) | 375 883 |
| `_s2NormCompact1024` seul, appel externe | 34 285 |

Même helper résident que `ZKNOX_falcon8` (code hash `0x661c9f13…3f409155`).
17 à 19 permutations par vérification sur les KAT 0..9 (une d'absorption), soit
~55 % du total ; le produit fusionné ~27 %. Falcon-512 (`ZKNOX_falcon8`) :
650 210.

168/168 tests sur tout le dépôt, dont 9 dans `test/falcon1024.t.sol` :
- les 100 vecteurs KAT NIST round 3 de Falcon-1024 acceptés, norme exacte égale
  à celle du modèle Python ;
- 12 cas aléatoires (sels, messages de 0 à 200 octets dont 96 pour une frontière
  de bloc, s2 d'amplitudes 0 à 6144, bords de centrage 6144/6145, clés 16 bits
  non réduites) : norme exacte égale au modèle ;
- produit fusionné contre `falconINTT1024(falconNTT1024(s2) ∘ h)` (transformées
  de l'étape 1, validées contre noble), saturé, clé 0xffff, fuzz 256 runs ;
- altérations (message, sel, s2, clé, clé d'un autre KAT), champ s2 ≥ q congru
  à une signature valide, longueurs, liaison du helper.

### Ajouts
- `pythonref/gen_ntt1024.py` émet aussi `falconProduct1024` : A0 (sans contrôle
  de plage, s2 déjà vérifié), A, B, puis dans le mot Barrett, t = 4, 2, Barrett,
  t = 1, produit par les champs bruts de la clé (un REDC), inverse t = 1, 2,
  Barrett, t = 4 ; B' et A' de l'étape 1 ; t = 512 avec 1024⁻¹ et le R manquant
  repliés, lanes stockées en 3q + 6144 − s1 (s1 < 3q). Planning dérivé et asserté
  comme à l'étape 1, imprimé en tête du fichier.
- `src/ZKNOX_falcon1024_core.sol` : sampler de `falcon_core8` à 1 024 sorties
  (bloc sans contrôle de sortie si i < 957, chemin groupé si i < 1021), norme s2
  SWAR sur 64 mots, `falcon1024_norm` (norme exacte, max si s2 hors plage) et
  `falcon1024_core`, borne 70 265 242.
- `src/ZKNOX_falcon1024.sol` : même interface et même liaison que
  `ZKNOX_falcon8`, s2 et ntth de 64 mots.
- `pythonref/model_ntt1024.py` rejoue aussi le produit lane par lane (bornes,
  lanes < 3q, égalité à INTT(NTT(s2) ∘ h)).
- `pythonref/gen_falcon1024_vectors.py` : décode `test/falcon1024-KAT.rsp`
  (sha256 vérifié, archive NIST vendorisée par noble) vers les entrées du
  vérifieur, calcule les normes par un modèle scalaire indépendant (hashlib
  SHAKE256), écrit `test/falcon1024_vectors.json`.
- `jsref/check_falcon1024_kat.mjs` : les 100 triplets repassés dans
  `falcon1024.verify` de noble (forme détachée 0x3A), messages altérés rejetés.

### Non fait
- Aucune optimisation propre à n = 1024 : biais et réductions repris de
  Falcon-512, deux Barrett dans l'aller du noyau intra-mot.
- Signeur ZKNOX (python, Ledger) en Falcon-1024 non confronté : seules les
  signatures NIST et noble le sont.

## [unreleased] — 2026-09-16 — Falcon-1024, étape 1 : NTT et NTT inverse (`ZKNOX_NTT_falcon1024.sol`)

### Measured
| | gas |
|---|---:|
| `falconNTT1024`, entrée compacte canonique | **182 550** |
| `falconINTT1024`, entrée compacte canonique | **207 756** |
| boucles scalaires de `ZKNOX_NTT.sol` à n = 1024 (tables par modexp, indicatif) | 6 345 294 |

Profil par défaut (solc 0.8.30, via-IR, runs 1e6). 6/6 tests dans
`test/ntt1024.t.sol` : 11 vecteurs de `@noble/post-quantum` 0.7.1 (NTT, INTT,
INTT∘NTT), référence scalaire à tables indépendantes, produit dans l'anneau
contre le produit naïf mod X¹⁰²⁴ + 1, aller-retour en fuzz (257 runs), rejet des
champs ≥ q.

### Ajouts
- `pythonref/gen_ntt1024.py` : générateur. Tables ψ_rev[i] = 7^brv10(i) mod q
  (7 d'ordre 2048), les 512 premières entrées égales aux tables Falcon-512 du
  dépôt. Le planning (biais, Barrett, réductions −4q) est dérivé par une analyse
  de bornes exacte et assertée (localité REDC, pas de retenue entre lanes), puis
  imprimé en tête du fichier Solidity (`--schedule` pour l'afficher seul).
- `src/ZKNOX_NTT_falcon1024.sol` (généré) : 128 mots de huit lanes de 32 bits,
  Montgomery R = 2¹⁶, table de 4 096 octets (aller puis inverse, forme Montgomery).
  Aller : A0 t = 512 (dépliage depuis le compact), A t = 256/128/64 (octets de
  mots, twiddles en constantes), B t = 32/16/8, W t = 4/2/1 en SWAR avec un
  Barrett en tête, sortie canonique regroupée directement dans le compact.
  Inverse : W' t = 1/2/4, B', A', A0' t = 512 avec 1024⁻¹ replié.
- `pythonref/model_ntt1024.py` : rejoue le planning lane par lane, vérifie les
  bornes du générateur, compare à la référence scalaire et aux vecteurs noble.
- `jsref/` : `gen_ntt1024_vectors.mjs` reconstruit l'anneau entier de
  `falcon.js` (`genCrystals` avec les options de `getIntPoly(10)`, vérifiées sur
  la source installée), contrôle produit et aller-retour, écrit
  `test/ntt1024_vectors.{json,sol}`.

### Non fait
- Chaîne fusionnée s1 = INTT(NTT(s2) ∘ h) et vérifieur Falcon-1024 (étape 2).
- Aucune optimisation des biais ni des réductions −4q de l'inverse, repris tels
  quels de Falcon-512.

## [unreleased] — 2026-09-09 — notre permutation Keccak-f[1600] (`test/f1600_zknox.hex`)

### Measured
| | gas |
|---|---:|
| helper Fireblocks, wrapper résident, une permutation | 40 448 |
| **notre helper, interface résidente, une permutation** | **39 974** (−1,2 %) |
| `ZKNOX_falcon8.verify`, KAT NIST, helper froid | 654 611 → **650 210** |

5,99x depuis l'origine. 153/153 tests ; helper de 23 846 octets, code hash
`0x661c9f13…3f409155`, trois interfaces : 800 octets = permutation sur 25
lanes propres, **801** = permutation sur 25 lanes répliquées (un octet ignoré
en plus, pour qu'aucune longueur de message alignée sur 32 octets ne
collisionne, l'entrée du hash final de ML-DSA faisant 832 octets), toute
autre longueur = SHAKE256 du calldata, 136 octets en sortie (l'entrée
groupée qu'utilise ETHDILITHIUM). Vérifié contre le helper Fireblocks par les
trois interfaces (forge : 16 états aléatoires, messages aléatoires) et contre
une référence Python sur un mini-EVM (`pythonref/check_keccak_helper.py`, qui
compte aussi le gas : 40 448 pour le wrapper Fireblocks, à 6 gas près de la
mesure forge ; 12 longueurs de message contre `hashlib.shake_256`).

### Le générateur (`pythonref/gen_keccak_helper.py`)
Même forme « Q » que Fireblocks (quatre copies de chaque lane de 64 bits par
mot de 256, état en mémoire, 24 tours en ligne droite) ; les choix qui font
la différence, tous mesurés sur le mini-EVM :
- **Rotations ρ à quatre opcodes** `shr(64, shl(r, X))` au lieu de sept
  (`or(shl(r, X), shr(64 − r, X))` demande X deux fois : DUP, SWAP, OR). Le
  prix : une copie valide perdue par tour. Les 25 lanes sont re-répliquées
  (`mul(and(x, 2⁶⁴ − 1), REP4)`, constantes gardées sur la pile pendant tout
  le corps) tous les trois tours, dans les stores de χ, et les cinq mots θ le
  sont à chaque tour, pour que le chemin θ n'emporte jamais de déchets dans
  les lanes. Une tentative avec ρ à quatre opcodes et θ à sept : re-réplication
  tous les deux tours, plus chère.
- **Complément de lanes** : les lanes 0, 5, 8, 14, 16, 20 sont stockées
  complémentées ; ce motif, point fixe du tour sur les drapeaux de complément
  trouvé par recherche exhaustive sur les 2²⁵ motifs, ramène χ de 25 NOT par
  tour à 7 (le motif XKCP de mémoire n'était pas un point fixe dans ce
  modèle). Complément à l'entrée, décomplément à la sortie.
- **Consommation en place** : dans χ (chaque lane de ligne sert trois fois)
  et dans θ (chaque parité de colonne deux fois), la dernière utilisation
  consomme l'opérande quand il est là où l'opération le prend (sommet pour
  NOT, sous le sommet pour AND/OR/XOR), sinon DUP ; ordres des sorties de χ
  et des mots θ choisis par recherche (120 + 120 ordres).
- Un suiveur de pile symbolique émet les DUP/SWAP et refuse toute profondeur
  au-delà de 16 (profondeur maximale utilisée : 13).

Par tour : 141 PUSH, 125 DUP, 76 XOR, 53 MLOAD, 29 SHL, 29 SHR, 28 AND, 28
MSTORE, 19 POP, 15 OR, 13 MUL, 10 SWAP, 7 NOT. Fireblocks : 137 PUSH, 107
DUP, 48 SWAP, 38 OR, 17 AND, 1 MUL, 8 NOT, le reste égal. Le gain net est
mince parce que l'arithmétique est au minimum des deux côtés ; ce qui reste
est de la pile.

### Non fait
- Accumuler les parités de colonnes du tour suivant pendant les stores de χ
  (−25 chargements par tour) : il faudrait cinq accumulateurs de plus sur la
  pile, 19 valeurs vives avec les mots θ et les lanes de ligne.
- Garder l'état complémenté entre les appels (interface « résidente
  complémentée », ~−130 gas par appel) : lie le sampler au motif du helper.

### Changed
- `ZKNOX_falcon8` se lie à `test/f1600_zknox.hex` et appelle la permutation
  résidente par `(st, 801)` ; `test/f1600_resident.hex` et
  `pythonref/gen_resident_helper.py` retirés (remplacés).
- La partie éponge du helper (absorption bloc par bloc avec inversion
  d'octets par lane, padding 0x1f/0x80, pression de 136 octets) est écrite
  dans le générateur ; le corps de permutation est un sous-programme appelé
  par les trois interfaces.

## [unreleased] — 2026-09-09 — huit lanes de 32 bits, Montgomery R = 2¹⁶, norme repliée dans le sampler (`ZKNOX_falcon8`)

### Measured (`forge test test/Benchmarks.t.sol`, KAT NIST, solc 0.8.30 via-IR, runs 1e6)
| Vérifieur | gas |
|---|---:|
| `ZKNOX_falcon_fused.verify` (quatre lanes, Barrett) | 726 912 |
| `ZKNOX_falcon8.verify` (huit lanes, Montgomery, norme dans le sampler, lanes résidentes) | **654 611** (−9,9 %) |

Depuis l'origine : 3 910 833 → 654 611, **5,97x**, helper résident froid.
Runtime `ZKNOX_falcon8` 19 745 octets ; 153/153 tests.

### Added
- `src/ZKNOX_NTT_falcon8.sol` (GÉNÉRÉ par `pythonref/gen_ntt8.py`, puis
  `forge fmt`) — `falconProduct8(s2, h)` : s1 = INTT(NTT(s2) ∘ h) sur 64 mots
  de HUIT lanes de 32 bits, réduction de Montgomery R = 2¹⁶ (−q⁻¹ mod R =
  12287) : `m = ((x & 0xffff)·12287) & 0xffff`, `r = (x + m·q) >> 16`. Le
  produit de correction tient dans une lane de 32 bits, là où le Barrett à
  quatre lanes a besoin de 64 bits pour x·M40 : moitié moins de
  papillons-mots dans les six couches alignées. Passes A (t = 256, 128, 64,
  lecture de s2 compact avec spread de huit champs vers huit lanes en trois
  étapes de masques), B (t = 32, 16, 8), noyau intra-mot scalaire (Barrett
  M = 21 pour revenir sous 2q, t = 4, 2, 1, produit pointwise par la clé
  compacte, inverse t = 1, 2, 4), B' (t = 8, 16, 32) et A' (t = 64, 128, 256
  avec 1/512 replié). Le noyau intra-mot est en SWAR sur le mot packé, sans
  variable de lane : t = 4, 2, 1 (biais 2q, 2q, 3q), Barrett, produit
  pointwise par les huit champs de la clé en un seul REDC (les valeurs
  portent alors un facteur R⁻¹, annulé par les constantes de la dernière
  couche : sommes × 7510 = 128R mod q, différences × 10323 = inv[1]·128R
  mod q), inverse t = 1, 2 (biais 5q, 10q), Barrett, t = 4 (2q). Biais aller
  alignés 2q, 2q, 2q, 3q, 3q, 4q (lanes < 3q, 5q, 7q, 10q, 13q, 17q), sommes
  inverses maintenues < 4q par soustraction conditionnelle (bit de garde
  2¹⁷) à chaque couche, sortie < 3q, stockée complémentée (3q + 6144 − s1ᵢ,
  le terme que le sampler ajoute à chaque candidat). Tables de twiddles en
  octets big-endian copiées depuis le code, lues par `mload` non aligné.
  222 314 (aller + inverse à quatre lanes) → **160 066**.

  Adressage : toutes les boucles de la chaîne avancent des pointeurs de la
  taille de leur pas (mot, octet de table, demi-mot de clé) au lieu de
  recalculer une adresse depuis le compteur. Les tables aller et inverse
  sont un seul constant contigu (l'entrée inverse est 1 024 octets plus loin
  que l'entrée aller de même rang) : le noyau lit ses six twiddles et son
  demi-mot de clé par trois pointeurs, un décalage constant et un demi
  alterné ; les passes B et B' lisent leurs sept twiddles par trois
  pointeurs. −7,7 k sur le verify (662 353 → 654 611).

  Les Barrett du noyau : trois au départ, deux après examen. Celui d'avant le
  produit par la clé tombe avec un biais 2q à la couche t = 1 (lanes < 4q,
  produit par un champ de 16 bits < 2³² − 2¹⁶q, prouvé par le modèle), au
  prix de biais 5q et 10q sur l'inverse. Les deux autres sont structurels :
  après t = 2 (lanes < 28q, le produit suivant déborderait) et avant l'inverse
  t = 4 (lanes < 20q, même raison). Un REDC réduit un produit ; ramener des
  sommes lazy sous 2q reste un Barrett à un pas.

  Le premier noyau intra-mot, en scalaires avec huit variables de lane,
  coûtait 123,7 k des 183 k : trop de variables vivantes pour le placement
  de pile de via-IR. La version SWAR est à 106,9 k, encore loin des ~30 k que
  le compte d'opérations annonce ; c'est le poste à reprendre depuis
  l'assembleur produit (voir « Ce qui reste »).
- `pythonref/model_ntt8.py` — modèle du schedule, chaque REDC asserte
  x + m·q < 2³², chaque produit final < q·R, 30 tirages dont les cas saturés,
  comparé au scalaire.
- `src/ZKNOX_falcon_core8.sol` — `hashToPointNormS1(salt, msg, helper, s1)` :
  l'ordre est inversé, s1 d'abord, puis le hash-to-point accumule
  `((t + 2q + 6144 − s1ᵢ) mod q − 6144)²` à chaque candidat accepté, sans
  jamais stocker h (un `mod`, une soustraction, un carré en complément à
  deux). Les quatre candidats d'une lane sont testés d'un coup
  (`((t & 0x7fff) + 0x0ffb) & t & 0x8000` ≠ 0 ⟺ t ≥ 5q, masques répliqués
  sur 64 bits) ; quand les quatre passent et qu'il reste quatre places, une
  seule branche et une seule lecture des quatre lanes de s1 (deux mots si
  elles chevauchent). `falcon_core8` : range check de s2 puis norme
  ‖s2‖² + ‖h − s1‖² ≤ sigBound. `ZKNOX_falcon8` : même API, même liaison de
  helper.
- `test/ntt8.t.sol` (4) : différentiel du produit contre les transformées à
  quatre lanes, lanes < 2q assertées, fuzz 256, saturés, clé hors plage ;
  `test/falcon8.t.sol` (7) : norme repliée contre le hash étendu et la norme
  scalaire (fuzz 256), décision de `falcon_core8` contre `falcon_core`, KAT
  (altérations refusées), longueurs, liaison ; bench « Verify NIST 8-LANE ».

### Correction d'ADR-004
« Montgomery ne vaut rien à q = 12289 » était vrai à quatre lanes de 64 bits
seulement : avec R = 2¹⁶ le REDC est local à une lane de 32 bits, et c'est ce
qui permet huit lanes par mot.

- **Lanes répliquées résidentes.** Le corps de permutation du helper
  travaille sur des mots où chaque lane de 64 bits est copiée quatre fois ;
  l'interface propre réplique à l'entrée et masque à la sortie, à chaque
  appel. `ZKNOX_falcon8` garde la forme répliquée entre les appels :
  absorption par XOR de lanes répliquées (× 0x0001…0001) dans l'état nul,
  permutation par l'interface de 832 octets (un mot de préfixe ignoré + 25
  mots répliqués, 25 mots répliqués en retour), sampler qui lit la copie
  basse (ses masques de byte-swap ont 64 bits, les trois autres copies
  tombent). Le wrapper résident `test/f1600_resident.hex` (19 417 octets,
  code hash `0x3926a288…8fb21337` épinglé par le constructeur) est GÉNÉRÉ par
  `pythonref/gen_resident_helper.py` autour du corps de permutation
  Fireblocks inchangé (extrait de `f1600_170.hex`, vérifié en ligne droite,
  sans accès au calldata ni au code ; état en 0x320..0x620, mode en 0x640) :
  dispatch sur la taille du calldata, 800 octets = interface propre
  d'origine (réplication à l'entrée, masque à la sortie), 832 = résidente,
  toute autre taille revert. Testé contre le helper d'origine par les deux
  interfaces sur 16 états aléatoires, les 25 lanes. Le helper propre reste
  celui de `fused` et `turbo`. −5,3 k à helper égal.

### Non repris (mesuré ou évalué)
- Norme de s2 sur huit lanes de 32 bits (A·rev(A)) : compté plus cher que
  notre version à seize champs de 16 bits (11,7 k), gardée.
- Premier essai de lecture groupée des lanes de s1 limité aux lots alignés
  (i mod 8 ≤ 4) : +12 k, le repli par candidat après un rejet reste
  désaligné longtemps ; la version à deux mots l'a remplacé (−10 k).

### Le noyau intra-mot, lu dans le bytecode
Le corps de boucle compilé (désassemblage de `out/ZKNOX_falcon8.sol/
ZKNOX_falcon8.json`, la boucle repérée par ses trois multiplications par 21)
fait **520 opcodes par mot, 1 647 gas estimés, 105 k sur 64 mots** : 42 MUL
(22 produits par twiddle ou par la clé, 14 dans les sept REDC, 6 dans les
trois Barrett), 71 AND, 35 SHR, 35 ADD, 24 OR, 8 MLOAD, aucun store
intermédiaire, aucune constante recopiée. Pas de gras de compilation : c'est
le coût de la formulation SWAR elle-même, où chaque opération Yul en vaut
~2,5 en opcodes (masques, DUP, SWAP). Le « ~30 k » annoncé comptait les
opérations Yul, pas les opcodes ; le plancher de cette formulation est ~100 k,
et les 22 multiplications sont incompressibles (huit pour le produit par la
clé, quatorze pour six couches de papillons sur huit lanes). Déplacer le
Barrett d'entrée après t = 2 (biais 5q, 6q) est neutre au gas près, gardé
parce que le schedule est plus lâche.

### Ce qui reste
- Le sampler à norme repliée : ~40 k de glue hors permutations. Repris :
  lanes de s1 complémentées à la source, les quatre candidats d'un lot
  étalés à 32 bits et ajoutés aux quatre lanes en une addition, chemin sans
  tests de borne pour les blocs qui ne peuvent pas atteindre 512 (départ
  < 445). −6 k sur le verify (671 313 → 665 118). Ce qui reste est par
  lane (byte-swap, test d'acceptation, lecture et étalement d'un lot, ~60
  opérations) et par coefficient (`mod`, centrage, carré, ~6) ; les
  variantes SWAR essayées sur papier (Barrett à quatre lanes plus
  correction, carrés par A·rev(A)) comptent à égalité, non faites.
  Plancher estimé ~35 k.
- Les permutations : le corps Fireblocks est au minimum arithmétique de
  Keccak-f (200 opérations par tour pour 206 théoriques, complément de
  lanes compris) ; 54 % de son coût est la machine à pile (156 accès mémoire
  et 154 DUP/SWAP par tour). Un générateur Keccak-f à ordonnancement
  optimisé vaudrait 10 à 15 %, c'est un projet ; le precompile (EIP-8052)
  est la vraie issue.
- Les permutations, 418 k, 62 % du total.

## [unreleased] — 2026-09-05 — profil de compilation : solc 0.8.30, via-IR, `optimizer_runs = 1000000`

### Measured (`forge test test/Benchmarks.t.sol`, vecteur KAT NIST)
| Vérifieur | 0.8.25 legacy, runs 10000 (avant) | **0.8.30 via-IR, runs 1e6 (après)** |
|---|---:|---:|
| `ZKNOX_falcon_fused.verify` | 755 683 | **726 898** (−3,8 %) |
| `ZKNOX_falcon_turbo.verify` | 1 327 039 | 1 315 117 |
| `ZKNOX_falcon_fast.verify` | 1 962 789 | 1 975 365 |
| `ZKNOX_falcon.verify` (référence scalaire) | 3 910 833 | 4 025 409 (+2,9 %) |

Depuis l'origine : 3 910 833 → 726 898, **5,38x**. Noyaux : NTTFW fusionnée
119 454 → 105 416, produit + INTT 131 149 → 116 898, normes 33 030 → 28 177,
`falcon_core_fused` 282 086 → 249 705 ; hash-to-point packé 421 498 →
425 993 (+1 %, le sampler préfère le legacy). Runtime `ZKNOX_falcon_fused`
19 342 → 18 254 octets ; 141/141 tests.

### Pourquoi
Transfert de ce qui a été appris sur ZKNoxHQ/ETHDILITHIUM (ADR-004 de ce
dépôt-là) : les noyaux packés sont nettement moins chers sous le pipeline IR
(ordonnancement de pile), et `optimizer_runs` doit être assez haut pour que
l'optimiseur de constantes de solc garde les constantes SWAR de 32 octets en
PUSH32 au lieu de les recopier par `codecopy` à chaque usage. Vérifié ici :
aucun `codecopy` de constante dans `ZKNOX_falcon_fused` sous aucun des deux
profils (solc 0.8.25 legacy n'était pas touché), le gain vient du pipeline IR.
via-IR avait été écarté en début de chantier (3-4 % mesurés sur la NTT
scalaire) ; avec solc 0.8.25 il ne compile pas la transformée fusionnée
(« Could not create stack layout after 1000 iterations »), solc 0.8.30 la
compile.

### Ce qui ne transfère pas d'ETHDILITHIUM
- Montgomery : à q = 12289 le Barrett à une étape (5 ops, 2 multiplications)
  bat un REDC à R = 2¹⁶ (6 ops, 3 multiplications), +5 gas par papillon-mot.
  Montgomery ne gagnait chez ML-DSA que parce que q = 23 bits impose un
  Barrett à deux étapes.
- Le layout packé, le spread de la forme compacte, le produit pointwise
  replié, les normes SWAR : déjà ici, c'est d'ici qu'ils viennent.

### Changed
- `foundry.toml` : `solc_version = "0.8.30"`, `via_ir = true`,
  `optimizer_runs = 1000000` dans les profils `default` et `ci` (`lite`
  passe en 0.8.30 aussi). Le bytecode déployé de tous les contrats change ;
  la référence scalaire `ZKNOX_falcon` et `ZKNOX_falcon_fast` perdent 1 à 3 %,
  ce sont les baselines, pas les produits.

## [unreleased] — 2026-09-03 — NTT radix-8 fusionnée, sampler Yul, normes SWAR (`ZKNOX_falcon_fused`)

Reprise des idées restantes de fireblocks-labs/evm-ml-dsa-verifier (cca262b)
après la SHAKE externe et la NTT packée : fusion de couches, décodage direct
dans le layout de l'arithmétique, échantillonneur sans `bytes`.

### Added
- `src/ZKNOX_NTT_falcon_fused.sol` (GÉNÉRÉ par `pythonref/gen_ntt_fused.py`,
  puis `forge fmt`) — la NTT packée réorganisée en passes radix-8 : chaque
  octet de mots est chargé une fois, traverse trois couches sur la pile et
  est stocké une fois (8 loads + 8 stores pour 12 papillons-mots au lieu de
  24 + 24, une itération de boucle pour 12 papillons au lieu d'une par
  papillon). Mêmes tables `psirev`, même twiddle par papillon que
  `ZKNOX_NTT_falcon_packed.sol`.
  - aller : A (t=256,128,64) lit directement la forme compacte (le spread
    16 bits -> lanes de 64 est une multiplication par `1 + 2^48 + 2^96 + 2^144`
    masquée, 4 ops au lieu de 15), B (t=32,16,8) avec les 7 twiddles du bloc
    packés dans le scratch 0x00, C (t=4 sur la paire, puis t=2 et t=1 dans le
    mot en SWAR, Barrett, biais 2q par couche). Sortie lazy < 19q.
  - inverse : C' (produit pointwise avec la clé publique COMPACTE replié dans
    l'extraction scalaire des lanes, `mulmod` exact ; t=1, t=2 scalaires ;
    t=4 packé), B' (t=8,16,32, sommes jamais réduites), A' (t=64,128,256,
    n^-1 replié dans la dernière couche, `psirev[1]*n^-1 = 1371` en littéral,
    sortie CANONIQUE). Plus de `_packFromCompact(ntth)`, `_vecMulPacked` ni
    `_unpackTo512`.
  - `_s2NormCompact` (range check + ||s2||² sur les 32 mots compacts) et
    `_normS1Packed` (||h - s1||² sur les 128 mots packés) en SWAR sur des mots
    de seize champs de 16 bits : canonicalisation et centrage par bit de
    signe de champ, somme des carrés par `E * rev(E)` (position 7 du produit
    de deux mots à huit champs de 32 bits = somme des huit carrés).
- `pythonref/gen_ntt_fused.py` — générateur. Les corps radix-8 (12 papillons)
  et les passes intra-mot (4 paires déroulées par mot de table) sont
  répétitifs et la discipline de pile (≤ 16 slots, codegen legacy, pas de
  spill) dépend de l'ordre exact des loads, temporaires et blocs : une seule
  source pour les six passes.
- `pythonref/model_ntt_fused.py` — modèle Python du schedule fusionné, validé
  couche par couche contre un modèle de la NTT packée sur 30 tirages dont le
  cas saturé (tous les coefficients à q-1) ; chaque multiplication Barrett
  asserte la localité de lane (`x*M40 < 2^64`), chaque branche soustractive
  asserte sa positivité.
- `src/ZKNOX_HashToPoint_packed.sol` — `hashToPointNISTPacked` : même
  fonction que `hashToPointNIST` (lectures 16 bits big-endian, acceptation
  `< 5q`, `% q`, 512 coefficients), mais l'échantillonneur est en Yul et lit
  les 17 lanes de l'état de l'éponge (une inversion d'octets par lane) au lieu
  d'un bloc `bytes` de 136 octets, et écrit directement le layout packé
  (4 coefficients par mot). Plus de `tmp`, de squeeze, de bounds checks ni de
  `%` checké.
- `src/ZKNOX_falcon_core_fused.sol` — `falcon_core_fused(s2, ntth,
  hashedPacked)` : range check d'abord (un coefficient ≥ q est rejeté avant
  toute arithmétique, comme dans `falcon_normalize`), puis
  `s1 = _nttInvFusedMul(_nttFwFused(s2), ntth)`, norme = ||s2||² +
  ||h - s1||², accepte ssi ≤ `sigBound` (34 034 726). Même décision que
  `falcon_core`, assertée.
- `src/ZKNOX_falcon_fused.sol` — `ZKNOX_falcon_turbo` avec les deux
  remplacements. Même API `verify(h, salt, s2, ntth)`, même liaison
  `EXTCODEHASH` du helper (ADR-002), mêmes contrôles de longueur.
- `test/ntt_fused.t.sol` (12) — différentiel de la transformée fusionnée
  contre la packée (aller mod q avec borne 19q assertée ; produit + inverse
  exact et canonique), 8 vecteurs fixes, 256 tirages de fuzz par direction,
  cas saturés des deux côtés ; normes contre une réécriture de
  `falcon_normalize`, drapeau de range sur les 16 positions avec q, q+1,
  0x3fff, 0x4000, 0x7fff, 0x8000, 0xc001, 0xffff ; mesures de composants.
- `test/falcon_fused.t.sol` (14) — `hashToPointNISTPacked` contre
  `hashToPointNISTFast` (vecteur KAT, 256 tirages (salt, message), longueurs
  0..296 pour les chemins de padding) ; `falcon_core_fused` contre
  `falcon_core` des DEUX côtés de la borne (balayage d'amplitude d'erreur
  autour de s1, fuzz), sur la borne exacte (norme = sigBound acceptée,
  sigBound + 3 refusée : 34 034 726 = 5833² + 104² + 4² + 2² + 1²), s2 hors
  plage rejeté malgré une norme nulle, entrées aléatoires ; KAT NIST
  (`ZKNOX_falcon`, turbo et fused acceptent ; bit de signature, message et
  salt altérés refusés) ; contrôles de longueur ; liaison du helper.

### Changed
- `test/Benchmarks.t.sol` — `Verify NIST FUSED cost`, `Falcon core FUSED
  cost` (décision assertée égale à `falcon_core`), `NIST HashToPoint PACKED
  (fresh mem)`. Le bench du core lit `pkc` en mémoire une fois pour les trois
  cores (32 SLOAD froids = 67 k sinon comptés dans la première mesure).

### Measured (forge 1.4.2-nightly c808c4cd, solc 0.8.25, evm cancun, optimizer 10000, legacy codegen)
| Mesure | Avant (turbo) | Après (fused) | Ratio |
|---|---:|---:|---:|
| `verify` NIST, vecteur KAT | 1 327 039 | **755 683** | 1,76x |
| `falcon_core` (packé -> fusionné) | 748 923 | 282 086 | 2,66x |
| NTTFW depuis la forme compacte | 218 880 | 119 454 | 1,83x |
| pack + VECMUL + NTTINV + unpack | 358 244 | 131 149 | 2,73x |
| `falcon_normalize` -> `_s2NormCompact` + `_normS1Packed` | 171 236 | 33 030 | 5,2x |
| `hashToPointNIST` FAST -> PACKED (mémoire fraîche, 8 blocs) | 535 067 | 421 498 | 1,27x |

Depuis l'origine : 3 910 833 -> 755 683, **5,17x**.

Ventilation du verify KAT (10 permutations, 1 absorb + 9 squeeze) :
permutations 418 k (55 %), sampler ~30 k, core 282 k, glue ~25 k. Le helper
Keccak-f est désormais le plancher : le reste du chemin fait 340 k.

Profil des passes : radix-8 ≈ 25 k chacune (16 octets, ~130 gas par
papillon-mot, contre ~330 dans la version couche par couche) ; intra-mot
C = 53 k, C' = 75 k (le produit pointwise à 4 multiplicateurs distincts par
mot impose l'extraction scalaire).

Taille : `ZKNOX_falcon_fused` 19 342 octets de runtime (turbo : 9 814), marge
EIP-170 5 234. Le déroulage ×4 des passes intra-mot et les constantes de
32 octets répétées en sont la cause ; accepté.

### Bornes
- aller : lanes canoniques en entrée, +2q par couche (V < 2q par Barrett,
  biais 2q), donc < 19q après neuf couches ; produits twiddle < 19q·q < 2^28.
- inverse : lanes < 2q après C', les sommes doublent par couche sans
  réduction (< 16q après B', < 128q avant la dernière couche), branche
  soustractive `u + Kq - v` < 2Kq ; tout produit < 128q·q < 2^31, toute
  multiplication Barrett < 2^58 (localité de lane jusqu'à 2^64).
- normes : champs de 16 bits, `v < 2q` -> `v + 2^15 - q < 2^16` sans retenue ;
  carrés < 2^26, huit carrés < 2^29 dans un champ de 32 bits, la position 6
  du produit (< 7·2^26) ne déborde jamais dans la position 7.

### Essayé puis ÉCARTÉ (mesuré)
- intra-mot inverse en SWAR (pointwise par `mul` + masque de lane, GS t=1/t=2
  packés, sommes lazy jusqu'à 1024q, schedule de biais 8/16/32/64/128/256/512
  validé dans le modèle) : 139 709 contre 131 149 pour la version scalaire.
  `mulmod` (8 gas, exact) bat un Barrett de lane (~33 gas avec ses PUSH)
  quand il en faut un par lane de toute façon.
- intra-mot aller en scalaires `mulmod` : 130 206 contre 119 454 en SWAR
  (là, une multiplication sert deux lanes).
- curseurs de twiddles sur la pile + fonctions Yul pour l'intra-mot
  (première version) : 72 674 / 86 450 contre 52 908 / 75 201 déroulé, tous
  twiddles extraits par décalage immédiat, scratch 0x00 pour S4 et S2.

### Not done
- clé publique pré-packée 4×64 (SSTORE2) : ~-29 k mais change l'interface.
- replier `_normS1Packed` dans la passe A' (les lanes canoniques sont sur la
  pile avant le store) : ~-8 k, écarté pour garder `_nttInvFusedMul` testable
  seul.
- `verifyNISTCompliant`, `ZKNOX_ethfalcon` / epervier : non portés, même
  recette applicable.

### Tests
`forge test` : 141/141 (114 existants + 27 nouveaux).

## [unreleased] — 2026-09-02 — SHAKE256 externalisé (helper Keccak-f[1600] déroulé)

### Added
- `src/ZKNOX_shake_fast.sol` — XOF SHAKE256 adossée à un contrat helper externe
  contenant la permutation Keccak-f[1600] entièrement déroulée (21 622 octets de
  runtime brut, `helpers/f1600_170.hex` de fireblocks-labs/evm-ml-dsa-verifier, MIT).
  Expose `f1600Fast170`, `shake256Fast`, `hashToPointNISTFast`.
  L'échantillonneur par rejet de `hashToPointNISTFast` est identique octet pour
  octet à celui de `hashToPointNIST` : seule la XOF change.
- `src/ZKNOX_falcon_fast.sol` — `ZKNOX_falcon` câblé sur `hashToPointNISTFast`,
  helper passé au constructeur et conservé en `immutable`. `falcon_core`,
  contrôles de paramètres et encodages inchangés.
- `test/f1600_170.hex` — runtime du helper (déployé en `setUp` via ffi + CREATE).
- `test/falcon_fast_helper.t.sol` — tests de la liaison du helper : primitive
  d'attaque (helper menteur -> le message ne lie plus), l'ancienne liaison
  `code.length != 0` l'acceptait, la liaison `EXTCODEHASH` la refuse à la
  construction, mutation d'un octet refusée, re-contrôle par appel après
  substitution de code, et non-régression sur le helper honnête. 7/7.

### Changed
- `makefile` — cible `bench` : `grep -A1 "Logs"` remplacé par un awk qui imprime
  le bloc de logs entier. L'ancien filtre ne gardait qu'une ligne après chaque
  en-tête `Logs:` et perdait donc silencieusement toute mesure émise en second
  dans un test — c'est-à-dire les trois chiffres FAST.
- `test/Benchmarks.t.sol` — ajout des mesures `NIST HashToPoint FAST`,
  `Verify NIST FAST`, `testBenchHashToPointNISTFastAlone` (mémoire fraîche) et
  `testBenchF1600` (une permutation, les deux voies). Les mesures existantes sont
  inchangées. Le vecteur de sortie rapide est asserté contre `expected_hash`,
  donc l'égalité bit à bit est testée, pas supposée.

## [unreleased] — 2026-09-02 — NTT packée SWAR (aller seulement)

### Added
- `src/ZKNOX_NTT_falcon_packed.sol` — NTT directe Falcon-512 en SWAR packé :
  128 mots de quatre lanes de 64 bits, coefficient 4w+j en lane j du mot w.
  q tenant sur 14 bits, une lane de 64 laisse 50 bits de marge : les sommes
  restent NON RÉDUITES sur les neuf couches, seule la multiplication par le
  twiddle est réduite, d'un seul pas de Barrett (M40 = floor(2^40/q)).
  Couches t = 256..4 alignées sur les mots, une multiplication scalaire pour
  quatre papillons ; t = 2 et t = 1 traitées dans le mot.
  Fournit aussi `_packFromCompact` et `_unpackTo512`.
- `test/ntt_packed.t.sol` — différentiel contre `_ZKNOX_NTTFW_vectorized` :
  8 vecteurs fixes, 256 tirages de fuzz, et le cas saturé (tous les
  coefficients à q-1, le pire pour la croissance des lanes). 4/4.

### Measured
| Chemin (depuis la forme compacte) | gas |
|---|---:|
| `Expand` + `NTTFW` (actuel) | 489 011 |
| `_packFromCompact` + `_nttFwPacked` | 219 120 |
| | **2,23x** |

`_nttFwPacked` seule : 189 803 contre 424 743.

### Bounds
Barrett laisse un résidu < 2q (12 316 mesuré au pire sur 4x10^5 tirages,
soit 1,001q). La branche soustractive ajoute un biais packé de 4q pour rester
positive par lane, donc la borne croît de 4q par couche : 37q = 454 693 < 2^19
après neuf couches. Le produit twiddle vaut alors < 2^33 et la multiplication
de Barrett < 2^59,4, tous deux dans la lane. Aucune retenue inter-lane.

- `src/ZKNOX_falcon_core_packed.sol` — `falcon_core` sur la NTT packée. Deux
  suppressions au-delà de la NTT : la clé publique est consommée directement en
  forme compacte (les deux `Expand` disparaissent), et l'aller-retour
  `Compact` -> `Expand` sur s1, identité pour des coefficients < 2^16, est
  supprimé. `falcon_normalize` est inchangée.
- `src/ZKNOX_falcon_turbo.sol` — `ZKNOX_falcon_fast` + coeur packé, mêmes règles
  de liaison du helper (`EXTCODEHASH`).

### Measured (packed, suite)
| | avant | après | ratio |
|---|---:|---:|---:|
| `NTTFW` (depuis compact) | 489 011 | 219 120 | 2,23x |
| `NTTINV` | 456 267 | 251 983 | 1,81x |
| `HALFMUL` complet | 1 154 793 | 579 281 | 1,99x |
| `falcon_core` | 1 414 965 | 763 951 | 1,85x |
| **`verify` NIST bout en bout** | **1 962 789** | **1 327 039** | **1,48x** |

Cumulé depuis l'origine : 3 910 833 -> 1 327 039, soit **2,95x**.

### Déroulage et fusion — essayé puis ÉCARTÉ
Trois passes successives sur la NTT directe, chacune mesurée :
189 803 (boucles) -> 174 775 (boucle interne deroulee x4) -> 169 774 (boucle de
couches deroulee, m/twds/offsets en immediats). **10,5 % au total**, pas le
facteur 2 attendu par analogie avec l'amont ML-DSA.

Le corps d'un papillon-mot fait ~50 gas d'opcodes reels pour ~240 mesures. Le
delta n'est ni la boucle ni les acces memoire : c'est le brassage de pile du
codegen legacy. Preuve : `--via-ir` echoue avec « Could not create stack layout
after 1000 iterations », et l'inlining manuel des fonctions Yul avait deja rendu
8 % plus tot pour la meme raison. J'ai teste cette hypothese : **elle est fausse**. Voir ci-dessous.

Cout : `ZKNOX_falcon_turbo` passait de 9 814 a 14 255 octets. 4 441 octets pour
20 020 gas, soit ~888 000 gas de deploiement pour economiser 20 000 par
verification — amorti en 44 signatures, et 4,4 Ko pris sur la marge EIP-170.
**Le deroulage n'est PAS dans cette version** : `ZKNOX_NTT_falcon_packed.sol`
est la variante a boucles, lisible, 9 814 octets. Le code deroule reste
disponible si la NTT redevient le goulot ou si la contrainte de taille saute.

### Differential coverage
`test/ntt_packed.t.sol` : NTT directe, NTT inverse, HALFMUL et `falcon_core`
comparés à leurs références, 4 campagnes de fuzz de 256 tirages chacune, plus
6 vecteurs fixes par étage et le cas saturé (tous coefficients à q-1). 10/10.
`Verify NIST TURBO` est mesuré sur le vrai vecteur KAT et rend true.

### via-IR : mesuré, et ce n'est pas le levier
`src/ZKNOX_NTT.sol` fait planter le generateur de layout de pile de solc 0.8.25
sous `--via-ir` (`StackHelpers.h`, « Could not create stack layout after 1000
iterations »). **Bug preexistant, sans rapport avec ce travail** : le depot echoue
pareil avec les fichiers packes retires. Seul ce fichier est en cause, les 17
autres de `src/` compilent. Le profil `lite` du depot, qui porte `via_ir = true`,
est donc inutilisable en l'etat.

En excluant ce fichier, mesure sous via-IR :
| | legacy | via-IR | gain |
|---|---:|---:|---:|
| `_nttFwPacked` | 169 774 | 163 336 | 3,8 % |
| `falcon_core` packe | 748 923 | 726 362 | 3,0 % |
| `NTTFW` baseline | 424 743 | 398 494 | 6,2 % |

3 a 4 %, pas le facteur espere.

### Plancher du design actuel
Le corps d'un papillon-mot aligne coute ~120 gas en comptant les DUP et PUSH
(que j'avais omis dans l'estimation initiale a 50), pour 232 mesures. Il n'y a
pas de facteur 5 cache : le design est proche de son plancher. Le levier
structurel restant est de passer a **8 lanes de 32 bits** au lieu de 4 de 64 :
q tenant sur 14 bits, 64 mots suffiraient au lieu de 128. Le produit twiddle
(2^33) ne tient pas dans 32 bits, il faudrait separer lanes paires et impaires
avant chaque multiplication, donc 2 multiplications et 2 Barrett par mot de 8
coefficients au lieu de 1 et 1 par mot de 4 : arithmetique inchangee par
coefficient, mais moitie moins de loads, stores et iterations. Estimation
25-30 %, non mesuree.

### Not done yet
Lanes de 32 bits, `falcon_normalize` packée (171 k, encore en
un-coefficient-par-mot alors que s1 arrive packé), `verifyNISTCompliant`,
et remonter le bug via-IR de `ZKNOX_NTT.sol`.

### Measured (forge 1.4.2-nightly c808c4cd, solc 0.8.25, evm cancun, optimizer 10000, legacy codegen)
| Mesure | Avant | Après | Ratio |
|---|---:|---:|---:|
| Keccak-f[1600], 1 permutation | 167 646 | 41 743 | 4,02x |
| `hashToPointNIST` (mémoire fraîche) | 2 183 809 | 535 067 | 4,08x |
| `ZKNOX_falcon.verify` (NIST) | 3 910 833 | 1 962 789 | 1,99x |

Part de la SHAKE dans le verify NIST : 55,8 % -> 27,3 %.
Coût ponctuel : déploiement du helper, 21 622 octets -> ~4,32 M de gas de code,
partagé par tous les vérifieurs de la chaîne.

### Security
- Helper lié par `EXTCODEHASH` (`F1600_CODEHASH =
  0x4afb4435879cdf8e50474c7aab2bc3a679caed432550ad6dba64f509309a817b`), contrôlé
  au constructeur ET re-contrôlé à chaque `verify`. Coût : +129 gas sur le verify,
  l'`EXTCODEHASH` absorbant les 2 600 gas de compte froid que le premier
  `STATICCALL` payait. Remplace le `code.length != 0` initial, qui laissait le
  déployeur choisir ce que SHAKE256 signifie.

### Tests
`forge test` : 98/98 OK (aucune régression). Le vecteur NIST hash-to-point sort
identique par les deux voies.


### Piste explorée, non implémentée : lanes de 32 bits
8 coefficients par mot au lieu de 4 exige d'abandonner Barrett pour Montgomery :
reduire un produit de 33 bits par Barrett demande ~60 bits d'espace de travail
(x*M40 = 2^60), quelle que soit la constante. Baisser le shift ne sauve rien —
a s=26 le residu part a 170q. Montgomery avec R = 2^16 et q' = 12287 tient dans
32 bits (intermediaire le plus large 2^31, soit 49,7 % de la lane avec une
reduction partielle SWAR toutes les deux couches). Modele Python valide contre
`_ZKNOX_NTTFW_vectorized` sur 6 vecteurs dont le cas sature.
Gain estime 20-25 % par NTT (~7-8 % du verify) : les 6 couches alignees passent
de 448 a 192 papillons-mots, mais les 3 couches intra-mot sont un match nul
exact (t=1 demande 4 twiddles distincts par mot en 32 bits contre 2 en 64) et
REDC coute 7 opcodes contre 5 pour Barrett. Rapport gain/risque juge inferieur
a celui de `falcon_normalize` packee.
