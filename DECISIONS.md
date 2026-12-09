# DECISIONS.md — ADR

## ADR-001 — Sortir Keccak-f[1600] du bytecode du vérifieur

**Statut** : proposé (branche de mesure)

**Contexte**
`hashToPointNIST` représente 2 183 809 gas sur les 3 910 833 d'un
`ZKNOX_falcon.verify`, soit 55,8 %. La permutation est écrite en Solidity pur
(`src/ZKNOX_shake.sol`, `f1600(uint64[25])`) : boucle sur un tableau mémoire,
rotations 64 bits reconstruites par shift/shift/or/masque, état recopié
octet par octet dans un `uint8[200]` à chaque squeeze. Mesurée ici : 167 646 gas
par permutation.

**Décision**
Déporter la permutation dans un contrat externe dédié, appelé en `STATICCALL`,
dont le runtime est la permutation 24 tours entièrement déroulée avec constantes
en immédiats et lanes à offsets fixes. Réutiliser l'artefact `f1600_170.hex` de
fireblocks-labs/evm-ml-dsa-verifier (MIT) plutôt que de le régénérer. Conserver
l'échantillonneur par rejet à l'identique pour que le delta mesuré soit celui de
la SHAKE et de rien d'autre.

**Conséquences**

*Positives* — 41 743 gas par permutation (4,02x). Le vérifieur NIST passe sous
2 M de gas, à 1,27x du variant non conforme `ZKNOX_ethfalcon` (1 547 336) contre
2,53x avant. Le bytecode du vérifieur ne grossit pas : la permutation déroulée
(~21 Ko) dépasserait EIP-170 si elle était inlinée, c'est précisément pourquoi
elle vit dans un contrat séparé.

*Négatives et risques* —
1. Dépendance de déploiement : un helper doit exister sur la chaîne
   (~4,32 M de gas, une fois, partagé). **Résolu** — voir ADR-002.
2. `f1600_core.hex` n'est reproductible depuis aucune source publiée — le
   générateur n'a pas été conservé. Seul `f1600_170.hex` est rebuildable à partir
   de lui. La confiance repose sur du différentiel (lib-keccak, 251 KAT SHAKE) et
   sur un SHA-256 épinglé, pas sur une provenance. Réintégrer cet artefact dans
   ETHFALCON déplacerait ce trou de provenance chez nous.
3. `verify` devient `view` au lieu de `pure`.
4. Chaque permutation est un `STATICCALL` : 2 600 gas au premier appel (adresse
   froide), 100 ensuite. Compté dans les chiffres ci-dessus.

**Alternatives écartées**
- Régénérer notre propre permutation déroulée : même gain attendu, mais coût de
  développement et de validation non nul pour un artefact déjà testé en amont.
  À reconsidérer précisément à cause du point 2.
- Garder Solidity et optimiser les rotations (représentation quadruplée des lanes,
  suppression des masques) : environ -4 200 gas/permutation d'après l'amont, très
  loin des -125 900 obtenus ici, parce que l'essentiel du surcoût est la boucle et
  le marshalling `uint8[200]`, pas la rotation.
- Basculer sur `ZKNOX_ethfalcon` (hash-to-point keccak, 94 077 gas) : moins cher
  mais non conforme NIST. Orthogonal : cet ADR sert les cas où la conformité
  FIPS est exigée.

**Répartition du gain** (1 648 742 gas économisés sur `hashToPointNIST`)
8 permutations sont nécessaires pour 512 coefficients (1 078 octets consommés,
8 blocs de rate). 8 x 125 903 = 1 007 224, soit 61 % du gain venant de la
permutation elle-même. Les 39 % restants (~641 k) viennent de la plomberie de
l'éponge : absorb/squeeze par mots de 32 octets avec inversion d'octets en
registre, au lieu du tampon `uint8[200]` parcouru octet par octet.


## ADR-002 — Lier le helper par EXTCODEHASH, pas par adresse

**Statut** : appliqué

**Contexte**
ADR-001 déporte Keccak-f[1600] dans un contrat externe. Le résultat d'une
vérification dépend donc du code présent à une adresse que le vérifieur ne
contient pas. La première version ne contrôlait que `helper.code.length != 0`,
au constructeur seulement. N'importe quel contrat passe ce test.

**Menace**
Un helper qui répond bien mais faux — bonne taille de retour, jamais de revert,
donc invisible pour les contrôles de vivacité de `f1600Fast170` — met la sortie
de SHAKE256 sous contrôle de son auteur, donc le point rendu par
`hashToPointNIST`, donc l'entrée de `falcon_core`. Le cas limite est mesuré dans
`test/falcon_fast_helper.t.sol` : avec un helper renvoyant un état constant, deux
couples (salt, message) distincts hachent vers le MÊME polynôme. Le message ne lie
plus rien. Un seul `s2` de norme courte trouvé une fois vaut alors pour tout
message et toute clé publique. Le choix du helper appartenant au déployeur du
vérifieur, c'est une hypothèse de confiance que `ZKNOX_falcon` n'avait pas.

**Décision**
Épingler `F1600_CODEHASH` en constante dans le vérifieur, contrôler
`helper.codehash` au constructeur et le re-contrôler au début de chaque `verify`.

**Conséquences**
- La liaison est lisible dans le source du vérifieur : personne n'a besoin de
  faire confiance au déployeur ni d'auditer une adresse à part.
- Liaison par contenu, donc helper fongible : un seul déploiement sert tous les
  vérifieurs de la chaîne, quelle que soit son adresse.
- Coût : +129 gas par `verify` (1 962 660 -> 1 962 789). `EXTCODEHASH` est le
  premier accès au compte, il absorbe les 2 600 gas de compte froid que le
  premier `STATICCALL` payait de toute façon.
- +144 octets de runtime (7 966 -> 8 110), soit 16 466 de marge EIP-170.

**Pourquoi aussi à chaque appel, et pas seulement au constructeur**
Depuis EIP-6780 (Cancun), `SELFDESTRUCT` ne supprime plus un compte hors de sa
transaction de création, donc le code d'une adresse est en pratique immuable et
un contrôle unique suffirait presque. « Presque » n'est pas un argument de
sécurité pour un coût nul. `test_per_call_recheck_catches_a_swapped_helper`
montre le contrôle attrapant une substitution post-construction.

**Ce que ceci ne règle pas**
Que le bytecode épinglé calcule bien Keccak-f[1600]. Le hash garantit qu'on
appelle *ce* bytecode-là, pas qu'il soit correct. Cette correction-là repose sur
le différentiel amont (lib-keccak, 251 KAT SHAKE) et reste sans provenance
reproductible (ADR-001, point 2).

## ADR-003 — Fusion radix-8 de la NTT, sampler Yul, normes SWAR : un vérifieur séparé, additif

**Contexte**
Après la SHAKE externe (ADR-001/002) et la NTT packée, `ZKNOX_falcon_turbo`
coûtait 1 327 039 gas : 535 k de hash-to-point (dont 334 k de permutations
incompressibles et ~200 k de glue Solidity du sampler), ~750 k de `falcon_core`
(NTT 190 k + INTT 252 k + normalize 171 k + pack/unpack ~80 k). Le déroulage et
via-IR avaient été mesurés à 3-10 % et écartés. Le levier réel du vérifieur
ML-DSA de fireblocks n'est pas le déroulage mais la fusion de couches : un
octet de mots chargé une fois pour trois couches.

**Décision**
1. Nouvelle transformée `ZKNOX_NTT_falcon_fused.sol`, générée, en six passes
   radix-8 (A, B, C / C', B', A'), avec le décodage compact -> lanes replié
   dans les loads de A, le produit pointwise par la clé compacte replié dans
   C', n^-1 replié dans A', sortie canonique. Le schedule est validé d'abord en
   Python (modèle avec assertions de bornes), puis en Solidity par différentiel
   contre la transformée packée (elle-même assertée contre la référence).
2. Échantillonneur hash-to-point en Yul lisant l'état de l'éponge, sortie
   packée. Même fonction mathématique, assertée égale sur le KAT et par fuzz.
3. Normes en SWAR 16 bits (`E * rev(E)`), range check en premier.
4. Un vérifieur SÉPARÉ `ZKNOX_falcon_fused` (même API, même liaison de helper)
   plutôt qu'une modification de `ZKNOX_falcon_turbo` : les trois versions
   (référence, turbo, fused) restent mesurables et différentiables dans un même
   run, et un audit peut lire la version lente comme spécification.
5. Le fichier Solidity de la transformée est un ARTEFACT GÉNÉRÉ (en-tête
   explicite, commande de régénération, `forge fmt` ensuite). Les corps
   radix-8 et les passes intra-mot déroulées ×4 sont répétitifs, et leur
   validité dépend de la discipline de pile du codegen legacy (≤ 16 slots
   atteignables, aucun spill) : une source unique évite qu'une correction sur
   l'une des six passes ne diverge des cinq autres.

**Conséquences**
- 755 683 gas par `verify` (1,76x vs turbo, 5,17x vs l'origine). Le helper
  Keccak-f (418 k pour 10 permutations sur le KAT) est désormais 55 % du coût
  et le plancher tant qu'on garde SHAKE256.
- Runtime 19 342 octets (marge EIP-170 5 234). Le déroulage ×4 et les
  constantes de 32 octets sont le prix des passes intra-mot sans curseur ; les
  passes radix-8 elles-mêmes sont compactes.
- Bornes lazy explicites (aller < 19q, inverse < 128q avant la dernière
  couche, produits < 2^31, Barrett < 2^58) documentées en tête de fichier et
  exercées par les vecteurs saturés. Toute modification du schedule doit
  passer par le modèle Python avant le générateur.
- La sécurité du verify ne change pas : mêmes contrôles de longueur, même
  range check sur s2 (fait AVANT la transformée, car le spread suppose des
  champs de 15 bits), même borne, même liaison du helper. La clé publique est
  consommée par `mulmod` sur ses champs de 16 bits, comme dans
  `_ZKNOX_NTT_HALFMUL_Compact` : un champ ≥ q est réduit mod q dans les deux
  versions.

**Ce qui a été mesuré et refusé**
Intra-mot inverse en SWAR (139 709 vs 131 149), intra-mot aller en scalaires
(130 206 vs 119 454), intra-mot avec curseurs et fonctions Yul (72 674 /
86 450 vs 52 908 / 75 201). Détail dans VERSION.md.

**Ce que ceci ne règle pas**
Le coût des permutations Keccak-f. Les ~30 k du sampler et les ~25 k de glue
sont les seules marges restantes hors NTT ; la NTT fusionnée est à ~130 gas par
papillon-mot pour ses passes alignées, proche du plancher du modèle 4×64.

## ADR-004 — Profil de compilation : solc 0.8.30, via-IR, `optimizer_runs = 1000000`

**Contexte**
Le vérifieur fusionné est fait de noyaux SWAR en assembleur avec des
constantes de 32 octets répétées ; leur coût dépend du codegen et de
l'optimiseur de constantes autant que de l'arithmétique (ETHDILITHIUM,
ADR-004). Le dépôt était en solc 0.8.25, legacy, runs 10000, et via-IR y
avait été écarté au début du chantier sur la NTT scalaire.

**Décision**
Profil `default` et `ci` en solc 0.8.30, via-IR, runs 1e6. Mesuré :
`ZKNOX_falcon_fused` 755 683 → 726 898, core 282 k → 250 k, sans changer
une ligne de Solidity. solc 0.8.25 ne sait pas placer la pile des passes
fusionnées sous via-IR ; 0.8.30 oui.

**Conséquences**
- 5,38x depuis l'origine. Le bytecode déployé change pour tous les contrats,
  y compris ceux qui ne sont pas des produits (référence scalaire +2,9 %).
- Règle : un noyau SWAR se mesure dans le contrat final sous le profil
  livré, et `grep codecopy` sur `forge inspect <contrat> asm` fait partie de
  la revue.
- Ce qui reste : 10 permutations Keccak-f pour le hash-to-point sur ce KAT,
  418 k, 58 % du total, plancher du Falcon NIST avec ce helper.

## ADR-005 — Huit lanes de 32 bits avec Montgomery R = 2¹⁶, norme de s1 dans le sampler

**Contexte**
ADR-004 concluait que Montgomery ne rapportait rien à q = 12289 ; c'était
vrai sur des lanes de 64 bits (Barrett M40 à 5 ops). La bonne lecture : avec
R = 2¹⁶ la multiplication de correction tient dans 32 bits, donc huit
coefficients par mot et moitié moins de papillons-mots dans les couches
alignées ; et le hash-to-point peut consommer h au fil de l'eau si s1 est
calculé avant.

**Décision**
1. Nouvelle chaîne `falconProduct8` (générée, modèle à bornes), sortie < 2q.
2. Ordre inversé dans `falcon_core8` : s1 d'abord, puis hash-to-point avec
   la norme accumulée par candidat, acceptation par lots de quatre.
3. Vérifieur séparé `ZKNOX_falcon8`, même API et même liaison ; `fused`
   reste mesurable à côté.

**Conséquences**
- 726 912 → 654 611, 5,97x depuis l'origine, helper froid. Les permutations
  résidentes, ~405 k, sont 61 % du total.
- `ZKNOX_falcon8` se lie au wrapper résident du helper (généré par
  `pythonref/gen_resident_helper.py`, code hash `0x3926a288…`), pas au helper
  propre de `fused`/`turbo` : un déploiement de plus par chaîne.
- Le noyau intra-mot est en SWAR : la version scalaire à huit variables de
  lane coûtait 123,7 k (placement de pile via-IR), la SWAR 106,9 k, puis
  ~100 k avec des pointeurs courants pour les twiddles et la clé. Lu dans le
  bytecode : ~500 opcodes par mot, 42 multiplications dont 22
  incompressibles, sans gras de compilation ; c'est le plancher de cette
  formulation.
- Règle d'écriture, reprise du premier code du dépôt : une boucle avance
  ses pointeurs de la taille de son pas, elle ne recalcule pas une adresse
  depuis un compteur. Vérifié sur toute la chaîne à huit lanes ; les seuls
  index qui restent sont ceux du sampler, dont la consommation est
  irrégulière.
- Les lanes répliquées résidentes sont reprises avec un wrapper à nous.

**Attribution**
Générateur, modèle, code et tests sont à nous. Le corps de permutation
Keccak-f et la glue SHAKE restent ceux de Fireblocks (MIT) ; le wrapper
résident est le nôtre autour de ce corps inchangé.

## ADR-006 — Notre permutation Keccak-f[1600]

**Contexte**
Les permutations sont 61 % du verify Falcon NIST. Le corps Fireblocks est
au minimum arithmétique de Keccak-f (200 opérations par tour pour 206
théoriques) ; la marge est dans la machine à pile.

**Décision**
Un générateur à nous (`pythonref/gen_keccak_helper.py`), même forme « Q »,
même double interface, validé contre Fireblocks sur les deux interfaces et
contre une référence Python sur un mini-EVM qui compte le gas
(`pythonref/check_keccak_helper.py`). Rotations ρ à quatre opcodes avec
re-réplication programmée, complément de lanes par un motif trouvé par
recherche exhaustive, consommation en place des opérandes. 39 974 gas par
permutation contre 40 448 ; `ZKNOX_falcon8` 654 611 → 650 210. Le helper
porte aussi l'entrée éponge (SHAKE256 du calldata, 136 octets en sortie)
pour qu'ETHDILITHIUM l'utilise tel quel.

**Conséquences**
- Le helper NIST de `falcon8` est le nôtre (code hash `0x661c9f13…`), à
  déployer depuis `test/f1600_zknox.hex` comme l'ancien ; `fused` et `turbo`
  restent sur le helper Fireblocks d'origine.
- Le gain est de 1,2 % par permutation : la conclusion d'ADR-005 tient, le
  vrai saut est le precompile (EIP-8052). Le générateur et le mini-EVM sont
  l'outillage pour continuer à tourner autour de la pile si on le veut.

**Attribution**
Fireblocks pour la forme Q et la glue SHAKE (MIT) ; générateur, motif de
complément, ordonnancement et vérificateur à nous.

> ADR-007 à ADR-009, ADR-011 et ADR-012 : branche `exp/falcon1024` (vérifieur
> Falcon-1024). La numérotation est partagée entre les deux branches.

## ADR-010 — Helper Keccak-f[1600] : rotation en deux opcodes, lanes résidentes sur la pile

**Contexte**
ADR-006 avait conclu que l'arithmétique du tour est au minimum et que la
marge est dans la machine à pile : par tour, 75 accès mémoire (deux lectures
et une écriture par lane) et 29 rotations à quatre opcodes. Les neuf ou dix
permutations de Falcon-512 font 60 % du verify (40 134 gas l'appel chaud), les
dix-sept de Falcon-1024 davantage.

**Décision**
1. ρ se fait en deux opcodes, `shr(64 − r, X)` : les copies 0..2 du mot en
   sortent valides, ce qui est exactement ce que garantissait la forme à quatre
   opcodes. Le suivi des copies (re-réplication des lanes tous les trois tours,
   des mots θ à chaque tour) ne change pas.
2. Dix lanes vivent sur la pile pendant toute la permutation, sous la
   constante de réplication : celles que ρπ lit avant que χ ne les récrive
   (diagonale x + y ≡ 0 mod 5, ligne y = 4 et la lane 21), lues par DUP, la
   nouvelle valeur prenant la case de l'ancienne. La disposition
   `[ret][lanes][KREP][mots θ][lanes de la ligne]` est stable d'un tour à
   l'autre ; le budget de profondeur (DUP16, SWAP16) limite à dix lanes, placées
   selon le moment où chaque ligne les lit. Les cinq lanes en mémoire que ρπ
   lit avant l'écriture de χ sont mises à jour en place.
3. Les ordres d'émission (mots θ, lanes d'une ligne, sorties de χ) sont cherchés
   par permutations sur le coût statique, une fois par sorte de tour, au lieu
   d'être fixés à la main.
4. L'interface du helper ne change pas (800, 801, éponge) ; seul le code hash
   lié par `ZKNOX_falcon8` change.

**Conséquences**
- 32 829 gas par permutation (−17,9 %), helper de 21 531 octets, code hash
  `0xcb38a39a…` ; `ZKNOX_falcon8` 650 210 → 583 504 avec l'absorption par
  mots.
- Les permutations restent les deux tiers du verify ; ce qui reste par tour
  est le minimum de cette représentation (θ : 25 lectures, χ : dix DUP par
  ligne, re-réplication 14 gas par mot). Un tour nettement moins cher demande
  une autre représentation de l'état, pas un meilleur ordonnancement.
- Les variantes antérieures restent reproductibles par options du générateur
  (`RHO2=0`, `RES=0`), la vérification passe toujours par le mini-EVM.

## ADR-013 — Produit dans les sous-anneaux X⁸ − ζ_w ; noyau par produit 512 bits, clé en forme partielle entrelacée

**Contexte**
Le produit s1 = INTT(NTT(s2) ∘ h) d'ADR-005 descendait les dix couches de la
NTT : six couches alignées sur les mots, puis trois couches intra-mot (t = 4,
2, 1), un pointwise par la clé en domaine NTT complet, trois couches intra-mot
inverses et six alignées. Le noyau intra-mot (sept REDC par mot, moitié de
DUP/SWAP/PUSH de via-IR) coûtait 100 k des 160 k gas du produit. Le même
découpage avait été fait d'abord sur Falcon-1024 (ADR-012 de la branche
`exp/falcon1024`), avec un noyau à quinze MUL par mot.

**Décision**
1. Le produit ne descend plus sous la couche t = 8 : après les six couches
   alignées, le mot w est le résidu de s2 modulo X⁸ − ζ_w (ζ_{2u} =
   ψ_rev[32 + u], ζ_{2u+1} = −ζ_{2u}, vérifié par `model_ntt8.py` contre la
   transformée complète). La clé est donnée dans la même forme (les six couches
   alignées de NTT appliquées à h) et doit être canonique (champs < q :
   `_keyOutOfRange8`, `verify` rend faux sinon). 64⁻¹ et le R⁻¹ du noyau sont
   repliés dans la dernière couche inverse. Sortie et sampler inchangés.
2. Le noyau calcule le produit du mot W (huit lanes < 2q) par les huit champs
   de clé posés sur des lanes de 32 bits K en deux opcodes : `lo = mul(W, K)`
   donne les lanes k = Σ_{m+j=k} W_m K_j, `hi = mulmod(W, K, 2²⁵⁶ − 1) − lo −
   [mm < lo]` le mot haut du produit 512 bits, c'est-à-dire le repli
   (Σ_{m+j=k+8}). Aucune retenue entre lanes : chaque lane est une somme d'au
   plus huit produits < 2q·q < 2³² (assertée par le modèle, qui compare les
   lanes de lo et hi aux sommes par lane). Puis REDC(hi) × ζ_w R + lo, REDC ;
   257 gas par mot.
3. Pour que les champs de clé tombent sur des lanes de 32 bits sans
   étalement (trois étapes de masques), le mot u de `ntth` porte les deux
   résidus 2u et 2u + 1 entrelacés : champ 2j + s = coefficient j du résidu
   2u + s. Les champs pairs sont les lanes de clé du mot 2u (`and`), les
   impairs celles du mot 2u + 1 (`shr(16)`, `and`). Même ordre sur Falcon-1024.

**Alternatives écartées**
- Garder l'ordre compact naturel de la clé et étaler huit champs sur huit
  lanes dans le noyau : ~12 opcodes par mot (~2 k gas) pour un format qui
  n'est de toute façon pas le domaine NTT.
- Donner la clé déjà étalée sur des lanes de 32 bits : deux fois plus de
  calldata (+1 024 octets, 16 gas l'octet).
- Replier ζ dans une seconde copie de la clé (K' = ζK) pour économiser la
  REDC du repli : double aussi la clé.
- `mulmod(W, K, 2²⁵⁶ − c)` pour obtenir lo + c·hi d'un coup : c·hi déborde
  des lanes de 32 bits pour tout représentant utile de ζ.
- Un sous-anneau de seize coefficients (une couche de moins) : quatre
  produits 512 bits par paire de mots et des REDC intermédiaires, plus cher
  que la couche économisée.

**Conséquences**
- `ZKNOX_falcon8.verify` 583 504 → 506 459 (−13,2 %), produit 160 066 → 79 793.
- Changement de format de la clé (`ntth`) : forme partielle entrelacée au
  lieu du domaine NTT complet ; tout encodeur de clé doit la produire
  (`pack_key(subring_key(h))` dans `model_ntt8.py`), une clé en domaine NTT
  complet est refusée. Décision à porter en production avec le vérifieur.
- Le noyau est à ~35 opcodes par mot ; ce qui reste du coût du produit est
  dans les six couches alignées de chaque côté.

## ADR-014 — Sampler à seize candidats partagé avec Falcon-1024, chaîne sur l'analyse de bornes exacte, KAT NIST comme référence

**Contexte**
Après ADR-013, le profil par fonction (py-evm, `pythonref/profile_evm.py`)
donnait : permutations 297 k, sampler 91 k, produit 76 k, norme de s2 12 k.
Le sampler datait du vérifieur à quatre lanes (quatre candidats par groupe,
un `switch` par groupe, quatre `mod`), 178 gas par candidat ; celui de
Falcon-1024 (seize candidats sur champs de 16 bits, sans branche) en coûte 72.
Il prenait s1 en lanes de 32 bits (3q + 6144 − x), le second en champs de
16 bits (2q − x) : il fallait la forme compacte en sortie du produit, donc des
lanes < 2q après le repli, ce que le schéma de biais fixes de `gen_ntt8.py`
ne garantissait pas (< 3q). Les KAT NIST de Falcon-512 n'étaient joués que
sur le vérifieur de référence.

**Décision**
1. `hashToPointNormS1c(salt, msg, helper, s1c, n)` dans `ZKNOX_falcon_core8.sol`
   sert les deux vérifieurs ; le produit rend la forme compacte 2q − x. Un
   seul sampler à maintenir et à modéliser (`model_sampler.py`, n = 512 et
   1024).
2. L'analyse de bornes par coefficient de Falcon-1024 devient `sched.py`,
   paramétrée par n ; `gen_ntt8.py` en tire ses biais et ses réductions (deux
   Barrett de sommes au lieu de cinq −4q conditionnels, pas de Barrett après
   le noyau), et la sortie du repli est prouvée ≤ 1,435q. `replay.py` porte
   les références scalaires et le rejeu lane par lane pour les deux tailles.
3. La vérification des champs de clé se fait dans le noyau, qui lit chaque
   mot de clé : `falconProduct8` rend `badKey`, `falcon_norm8` rend la norme
   maximale si non nul et `falcon_core8` rejette.
4. `verify` prend ses tableaux en `calldata` et les copie par `calldatacopy` ;
   l'ABI ne change pas.
5. Les KAT NIST sont la référence du vérifieur : `gen_falcon_vectors.py 512`
   décode les 100 vecteurs du fichier `.rsp` en entrées du vérifieur avec la
   norme exacte, le test les joue tous, noble les re-vérifie.

**Conséquences**
- `ZKNOX_falcon8.verify` 506 459 → 447 047 ; 158 tests.
- Hors permutations, il reste 135 k (sampler 37 k, produit 76 k, norme de s2
  12 k) ; les permutations (9 × 33 k, nombre fixé par la spécification) sont
  les deux tiers du vérifieur.
- Le profil montre que les passes NTT sont à ~30 opcodes par papillon-mot
  (REDC de six opcodes, un MUL de twiddle, deux additions, une soustraction),
  et le groupe du sampler à 267 opcodes dont 72 de DUP/SWAP : le reste des
  gains côté Solidity est de l'ordre de 10 %.

## ADR-015 — Helper Keccak-f[1600] : copies valides en haut du mot, tours planifiés

**Contexte**
Après ADR-010, une permutation coûte 32 829 gas et les permutations font 69 %
de `ZKNOX_falcon8.verify`. ADR-010 concluait que le tour était au minimum de
la représentation. Le profil du corps par classe d'opcode (1 351 gas par tour)
montre quatre postes qui ne sont pas l'arithmétique du tour :
- la re-réplication, 4 480 gas par permutation : les cinq mots θ à chaque
  tour, parce que `shr(63, C)` leur fait perdre une copie, et les 25 lanes
  tous les trois tours ;
- le trafic des lanes : deux lectures et une écriture par tour, 18 gas pour
  une lane en mémoire, 11 pour une lane résidente ;
- les opérandes copiés à leur dernier usage puis dépilés (environ 900 gas) ;
- le complément des lanes du motif en entrée et en sortie (180 gas).

**Décision**
1. Les copies valides sont ancrées en haut du mot : un mot est valide sur
   [lo, 256). ρ et la rotation de θ sont des `shl`, qui montent lo du
   décalage ; θ ne perd plus qu'un bit. Les mots θ ne sont plus re-répliqués.
   Aux tours 3, 6, …, 21, ρ reconstruit les lanes depuis leur copie haute et
   les tourne par une seule multiplication, `mul(shr(192, X), REP4 << r)` ; le
   dernier tour re-réplique ses sorties.
2. Le tour n'est plus émis par gabarits. Un planificateur (A* sur le contenu
   de la pile, actions au grain d'une parité, d'un mot θ, d'un b, d'une
   sortie) choisit l'ordre des actions et de leurs opérandes, consomme chaque
   opérande à son dernier usage et garde quatre plans partiels par ligne.
3. Onze lanes résident sur la pile, le maximum que permet SWAP16 avec les
   cinq mots θ. Sept sont écrites avant d'être lues et s'échangent avec leur
   nouvelle valeur par un seul SWAP, l'ancienne devenant aussitôt le b de sa
   ligne. La liste et l'ordre des lignes viennent d'une recherche locale sur
   le coût planifié (`pythonref/search_keccak_layout.py`).
4. χ suit le motif {1, 7, 8, 14, 17, 22}, à cinq NOT par tour avec copie
   complémentée partagée. Le premier et le dernier tour font la transition
   avec les lanes en clair : l'état n'est jamais complémenté hors des 24
   tours.
5. L'appel résident lit son tour 0 dans le calldata. Les interfaces (800, 801,
   éponge) et leur sémantique ne changent pas ; seul le code hash lié par
   `ZKNOX_falcon8` change.
6. Le contrôle ne repose plus sur les seuls états aléatoires :
   `check_keccak_helper.py` prouve les fenêtres valides sur le bytecode, et
   `--rounds` vérifie chaque tour séparément (degré 2 au plus sur le bytecode,
   état après chaque tour sur 2 000 états).

**Conséquences**
- 28 227 gas par permutation (−14,0 %), helper de 23 062 octets, code hash
  `0x3e4c343b…925c2fc0` ; `ZKNOX_falcon8.verify` 447 047 → 405 629.
- La conclusion d'ADR-010 est corrigée sur un point : la marge était dans le
  sens des rotations et dans l'ordonnancement, sans changer de représentation.
- Ce qui reste par tour courant (1 090 gas) : l'arithmétique (76 XOR, 25
  AND/OR, 5 NOT, 29 décalages, la constante de tour : 495 gas), 91 DUP (273),
  les 14 lanes en mémoire (249), 21 SWAP et 5 POP (73). La marge restante
  connue est l'interface à copie haute seule (144 gas, voir VERSION.md), qui
  touche le sampler.
- Marge EIP-170 : 1 514 octets. Chaque tour fusionné pèse 25 constantes de 32
  octets.
- Le générateur met environ deux minutes. `PLAN=0 TOP=0` régénère le helper
  d'ADR-010 à l'octet près.
- Un déploiement de helper par chaîne pour ce code hash, comme à chaque
  changement du helper.
