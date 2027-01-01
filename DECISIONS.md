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

## ADR-007 — Falcon-1024 : convention NTT, découpage des couches, entrée canonique

**Contexte**
Le vérifieur Falcon-1024 réutilise la machinerie huit lanes de Falcon-512
(ADR-005). Il faut fixer la convention de la NTT (elle définit la clé publique
en domaine NTT que recevra le vérifieur), le découpage des dix couches sur des
mots de huit coefficients, et le traitement des champs d'entrée ≥ q.

**Décision**
1. ψ_rev[i] = 7^brv10(i) mod q, boucles de eprint 2016/504 comme
   `ZKNOX_NTT.sol`, inverse normalisée par 1024⁻¹. C'est la convention de
   `@noble/post-quantum` (falcon, racine 7, brvBits 10) et, restreinte à 512
   entrées, celle déjà en place pour Falcon-512 : ntth Falcon-1024 et Falcon-512
   partagent la même tour de racines.
2. Couches 1 + 3 + 3 + 3 : t = 512 seule (paires de mots à distance 64), puis
   les passes radix-8 A et B de Falcon-512 et le noyau SWAR intra-mot.
3. Les fonctions publiques exigent des champs < q et le vérifient pendant le
   dépliage (un OR par demi-mot). Avec des champs de 16 bits, l'aller dépasse
   la localité REDC à t = 8 (analyse du générateur). Accepter 16 bits
   demanderait un Barrett sur l'entrée, non mesuré.
4. Référence externe : `@noble/post-quantum` épinglé à 0.7.1, vecteurs générés
   et commités, pas d'appel à node pendant `forge test`.

**Conséquences**
- Un Barrett de plus que Falcon-512 dans l'aller (22q en sortie de B, avant
  t = 4) ; l'inverse garde lanes < 4q avec −4q conditionnel sur les sommes à
  partir de t = 4.
- Les vecteurs noble ne passent pas par le signeur : la convention de ntth
  côté signeur Falcon-1024 (python, Ledger) reste à confronter à l'étape 2.

## ADR-008 — Vérifieur Falcon-1024 : contrat séparé, même helper, KAT NIST comme référence

**Contexte**
L'étape 1 (ADR-007) a fixé la convention NTT et livré les transformées. Il reste
le produit fusionné, le hash-to-point à 1 024 sorties, la norme et le contrat.

**Décision**
1. Contrat séparé `ZKNOX_falcon1024`, interface de `ZKNOX_falcon8` (message,
   sel de 40 octets, s2 et ntth compacts de 64 mots), lié par code hash au même
   helper Keccak résident : un seul helper déployé pour les deux tailles.
2. Produit fusionné généré dans le même fichier que les transformées ; seuls le
   noyau intra-mot et la dernière couche diffèrent. Les champs de la clé ne sont
   pas contrôlés (comme en 512) : le noyau accepte 16 bits, borne assertée.
3. Sampler et norme repris de `falcon_core8`, seuls les seuils de sortie
   changent ; conventions NIST round 3 inchangées (SHAKE256(sel ‖ message),
   candidats 16 bits big-endian < 5q), borne ⌊β²⌋ = 70 265 242.
4. Référence d'acceptation : les 100 KAT NIST Falcon-1024 (même archive que le
   fichier 512 déjà présent, identique octet pour octet à celui vendorisé par
   noble), décodés hors chaîne ; normes exactes par un modèle Python
   indépendant ; triplets revérifiés par noble.
5. `falcon1024_norm` exposé (norme exacte) pour tester l'égalité de norme
   plutôt que la seule décision.

**Conséquences**
- 1 254 638 gas sur le KAT 0, ~1,93x Falcon-512 ; les permutations (17 à 19)
  en font plus de la moitié, le produit ~27 %.
- La convention ntth est validée par les KAT NIST et par noble ; un signeur qui
  fournirait ntth dans une autre convention (autre racine, autre ordre) serait
  rejeté, ce qui reste à vérifier pour le signeur Ledger en Falcon-1024.

## ADR-009 — Falcon-1024 : bornes par coefficient et réductions placées par recherche ; sampler à huit candidats

**Contexte**
Après ADR-008, le vérifieur coûte 1 254 638 gas, dont ~710 k de permutations
fixes. Le produit reprenait l'analyse uniforme de Falcon-512, qui ajoutait une
couche de croissance et imposait deux Barrett intra-mot et un −4q sur les sommes
de toutes les couches alignées inverses. Le sampler traitait quatre candidats par
lane.

**Décision**
1. Les biais et réductions sont dérivés d'une analyse par coefficient avec les
   twiddles réels (`pythonref/sched1024.py`), source unique du générateur et du
   modèle. Les emplacements des réductions sont choisis par une recherche
   exhaustive avec élagage, pondérée en opérations-mots, et figés dans le module.
2. Les sommes réduites des passes alignées utilisent un Barrett (M = 21) en
   instruction séparée plutôt qu'un −4q conditionnel en expression dupliquée.
3. Le sampler groupe huit candidats et tolère zéro, un ou deux rejets en SWAR ;
   au-delà, candidat par candidat.
4. Pas de fusion de passes ni de découpe du noyau : mesurées plus chères.

**Conséquences**
- 1 185 270 gas sur le KAT 0 ; hors permutations −12,7 %. Les permutations sont
  désormais ~60 % du coût : le prochain gain est dans le helper (ADR-006), pas
  dans le vérifieur.
- Le produit dépend de bornes plus serrées : toute modification des tables ou
  des passes doit repasser par `sched1024.py` (le générateur échoue si une borne
  casse, le modèle le vérifie sur valeurs concrètes).
- Le sampler suppose des lanes de s1 dans [3q + 6144 − (3q − 1), 3q + 6144] et
  des candidats < 2¹⁶ ; le produit garantit s1 ≤ 19 540.
- Le planning exact s'appliquerait aussi à Falcon-512 ; non fait.


## ADR-010 — Helper Keccak-f[1600] : rotation en deux opcodes, lanes résidentes sur la pile

**Contexte**
Après ADR-009, les 17 à 19 permutations de Falcon-1024 font 60 % du verify
(40 134 gas l'appel chaud). ADR-006 avait conclu que l'arithmétique du tour est
au minimum et que la marge est dans la machine à pile : par tour, 75 accès
mémoire (deux lectures et une écriture par lane) et 29 rotations à quatre
opcodes.

**Décision**
1. ρ se fait en deux opcodes, `shr(64 − r, X)` : les copies 0..2 du mot en
   sortent valides, ce qui est exactement ce que garantissait la forme à quatre
   opcodes. Le suivi des copies (re-réplication des lanes tous les trois tours,
   des mots θ à chaque tour) ne change pas.
2. Neuf lanes vivent sur la pile pendant toute la permutation, sous les deux
   constantes de réplication : celles que ρπ lit avant que χ ne les récrive
   (diagonale x + y ≡ 0 mod 5 et ligne y = 4), lues par DUP, la nouvelle valeur
   prenant la case de l'ancienne. La disposition
   `[ret][lanes][K64][KREP][mots θ][lanes de la ligne]` est stable d'un tour à
   l'autre ; le budget de profondeur (DUP16, SWAP16) limite à neuf lanes, placées
   selon le moment où chaque ligne les lit.
3. Les ordres d'émission (mots θ, lanes d'une ligne, sorties de χ) sont cherchés
   par permutations sur le coût statique, une fois par sorte de tour, au lieu
   d'être fixés à la main.
4. L'interface du helper ne change pas (800, 801, éponge) ; seul le code hash
   lié par `ZKNOX_falcon8` et `ZKNOX_falcon1024` change.

**Conséquences**
- 33 015 gas par permutation (−17,4 %) ; Falcon-1024 1 185 222 → 1 067 038 sur
  le KAT 0, Falcon-512 650 210 → 587 642. Le helper fait 19 200 octets (puis
  32 829 gas et 21 531 octets avec dix lanes et cinq lanes mises à jour en
  place, code hash `0xcb38a39a…`).
- Les permutations restent la moitié du verify Falcon-1024 ; ce qui reste par
  tour est le minimum de cette représentation (θ : 25 lectures, χ : dix DUP par
  ligne, re-réplication 14 gas par mot). Un tour nettement moins cher demande
  une autre représentation de l'état, pas un meilleur ordonnancement.
- Les variantes antérieures restent reproductibles par options du générateur
  (`RHO2=0`, `RES=0`), la vérification passe toujours par le mini-EVM.

## ADR-011 — Falcon-1024 : sampler à seize candidats sur champs de 16 bits, produit rendu en forme compacte

**Contexte**
Le sampler d'ADR-009 travaillait par huit candidats dépliés en lanes de 32 bits
pour pouvoir ajouter 3q + 6144 − s1_i (17 bits), avec un dépliage de 18 opcodes
par groupe et une 17ᵉ lane traitée à part ; ~130 k gas de glue pour ~1 100
candidats.

**Décision**
1. Le produit rend s1 en forme compacte (64 mots de seize champs de 16 bits,
   ordre des coefficients), chaque champ valant 2q − x avec x < 2q congru à s1_i.
   La dernière couche inverse regroupe les lanes (trois étapes de cinq opcodes).
2. Le sampler prend seize candidats (quatre lanes) par groupe et reste sur des
   champs de 16 bits : rejets retirés par masques (jusqu'à deux), t mod q par
   l'estimation du quotient ⌊(⌊t/4096⌋ + 1)/3⌋ − [t ≥ 8192] (q = 3·2¹² + 1) et un
   −q conditionnel, même réduction sur la somme t' + c_i < 3q, repli en
   |centré|, seize carrés sommés par deux multiplications.
3. Les lanes qu'un bloc laisse après ses groupes de quatre sont copiées devant
   l'état ; le bloc suivant les lit dans son premier groupe. Plus de chemin
   spécial pour la 17ᵉ lane.
4. Le modèle 256 bits (`pythonref/model_sampler1024.py`) rejoue les deux niveaux
   (groupe, planning par blocs) contre la définition scalaire ; le fuzz Foundry
   compare au sampler à quatre candidats conservé dans le test.

**Conséquences**
- Verify KAT 0 1 067 038 → 1 057 215, moyenne 1 082 370 → 1 065 456 ; la glue du
  sampler passe de ~130 k à ~105 k, le regroupement du produit coûte ~7 k. Le
  gain net est modeste : le coût par candidat est maintenant dans
  l'ordonnancement via-IR du corps du groupe (~1 000 gas pour ~160 opérations
  Yul), pas dans l'algorithme.
- `falconProduct1024` change de forme de sortie (64 mots au lieu de 128) ; tout
  consommateur du produit doit lire 2q − x sur champs de 16 bits.
- Le sampler suppose c_i ∈ (0, 2q] et des candidats < 2¹⁶ ; le produit garantit
  x ≤ 19 540 (`sched1024.py`, borne de sortie du repli 2q − 1).
- Même schéma applicable au sampler de Falcon-512 (`ZKNOX_falcon_core8.sol`) ;
  non fait.

## ADR-012 — Falcon-1024 : produit dans les sous-anneaux X⁸ − ζ_w, clé en forme partielle

**Contexte**
Après ADR-011, le noyau intra-mot du produit (trois couches aller, pointwise,
trois couches inverse, sept REDC) coûte 198 k gas, soit 1 550 par mot, dont la
moitié en DUP/SWAP/PUSH de via-IR. Un générateur de bytecode aurait réduit cette
moitié ; l'algèbre permettait mieux.

**Décision**
1. Le produit ne descend plus sous la couche t = 8 : après les sept couches
   alignées, le mot w est le résidu de s2 modulo X⁸ − ζ_w (ζ_{2i} = ψ_rev[64+i],
   ζ_{2i+1} = −ψ_rev[64+i], vérifié par `model_ntt1024.py` contre la transformée
   complète). La clé est donnée dans la même forme (`ntth` = les sept couches
   alignées de NTT appliquées à h, `model_ntt1024.ref_fw7`), et chaque mot est
   multiplié dans son sous-anneau : huit produits SWAR du mot par un champ de
   clé, accumulés décalés de j lanes, les lanes qui sortent en haut (le repli
   × ζ) gardées à part, deux REDC, le R⁻¹ du noyau replié dans la dernière
   couche avec 128⁻¹ (sept couches inverses). 605 gas par mot.
2. La clé doit être canonique (champs < q) : le noyau somme huit produits par
   lane. `falcon1024_norm` la vérifie et renvoie la norme maximale sinon
   (`verify` rend faux). Un champ ≥ q n'est pas un encodage de clé valide.
3. `sched1024.py` modélise le noyau comme une étape (« sub ») de l'analyse de
   bornes ; la recherche des réductions de l'inverse repart de la sortie du
   noyau (≤ 2,95q) et garde les Barrett des sommes à t = 32 et t = 256.

**Conséquences**
- Produit 327 k → 207 k gas, verify KAT 0 1 057 215 → 943 160 (puis 901 909
  avec le sampler sans branche et le helper à dix lanes).
- Changement de format de la clé Falcon-1024 (`ntth`) : tout encodeur de clé
  doit produire la forme partielle (`gen_falcon1024_vectors.py` le fait,
  `test/falcon1024_vectors.json` est régénéré) ; une clé en domaine NTT complet
  n'est plus acceptée telle quelle.
- Le même découpage s'applique à Falcon-512 (`gen_ntt8.py`, `ZKNOX_falcon8`,
  noyau de 100 k) avec le même changement de format de clé ; fait (ADR-013),
  qui change aussi l'ordre des champs de la clé des deux vérifieurs.
- Le niveau 7 est le bon : un sous-anneau de 16 coefficients quadruple le coût
  des produits pour une couche de moins, un sous-anneau de 4 ne permet pas de
  multiplier les deux moitiés d'un mot par des scalaires différents en un MUL.

## ADR-013 — Falcon-512 dans les sous-anneaux ; noyau par produit 512 bits, clé entrelacée

**Contexte**
ADR-012 laissait Falcon-512 sur le noyau intra-mot (trois couches, pointwise,
trois couches : 160 k gas pour le produit) et notait que le découpage en
sous-anneaux s'y appliquait, mais que le format de la clé du vérifieur en
production changerait. Sur Falcon-1024, le noyau par sous-anneau coûtait encore
605 gas par mot : huit produits SWAR du mot par un champ de clé, chacun
accumulé décalé de j lanes avec un accumulateur de repli pour les lanes qui
sortent en haut — 15 MUL et une trentaine de décalages et d'additions.

**Décision**
1. Falcon-512 passe au même découpage : six couches alignées (t = 256 … 8), le
   mot w est le résidu de s2 modulo X⁸ − ζ_w (ζ_{2u} = ψ_rev[32 + u],
   ζ_{2u+1} = −ζ_{2u}), la clé est donnée dans cette forme et doit être
   canonique (`_keyOutOfRange8`, `verify` rend faux sinon) ; 64⁻¹ et le R⁻¹ du
   noyau sont repliés dans la dernière couche inverse. Sortie et sampler
   inchangés.
2. Le noyau des deux vérifieurs calcule le produit du mot W (huit lanes < 2q)
   par les huit champs de clé posés sur des lanes de 32 bits K en deux
   opcodes : `lo = mul(W, K)` donne les lanes k = Σ_{m+j=k} W_m K_j, le mot
   haut du produit 512 bits, `hi = mulmod(W, K, 2²⁵⁶ − 1) − lo − [mm < lo]`,
   donne le repli (Σ_{m+j=k+8}). Aucune retenue entre lanes : chaque lane est
   une somme d'au plus huit produits < 2q·q < 2³², exactement la condition
   que l'accumulateur précédent exigeait déjà (assertée par les modèles, qui
   comparent les lanes de lo et hi aux sommes par lane). Puis REDC(hi) × ζ_w R
   + lo, REDC ; 257 gas par mot.
3. Pour que les champs de clé tombent sur des lanes de 32 bits sans
   étalement (trois étapes de masques), le mot u de `ntth` porte les deux
   résidus 2u et 2u + 1 entrelacés : champ 2j + s = coefficient j du résidu
   2u + s. Les champs pairs sont les lanes de clé du mot 2u (`and`), les
   impairs celles du mot 2u + 1 (`shr(16)`, `and`). Cet ordre vaut pour les
   deux vérifieurs (`model_ntt8.pack_key`, `model_ntt1024.pack_key`).

**Alternatives écartées**
- Garder l'ordre compact naturel de la clé et étaler huit champs sur huit
  lanes dans le noyau : ~12 opcodes par mot (~2 k gas sur Falcon-512, ~4,5 k
  sur Falcon-1024) pour un format qui n'est de toute façon pas le domaine NTT.
- Donner la clé déjà étalée sur des lanes de 32 bits : deux fois plus de
  calldata (+1 024 / +2 048 octets, 16 gas l'octet).
- Replier ζ dans une seconde copie de la clé (K' = ζK) pour économiser la
  REDC du repli : double aussi la clé.
- `mulmod(W, K, 2²⁵⁶ − c)` pour obtenir lo + c·hi d'un coup : c·hi déborde
  des lanes de 32 bits pour tout représentant utile de ζ.

**Conséquences**
- `ZKNOX_falcon8.verify` 583 504 → 506 459 (−13,2 %), `ZKNOX_falcon1024.verify`
  901 861 → 857 185 (−5,0 %) sur le KAT 0.
- Changement de format de la clé Falcon-512 (`ntth`) : forme partielle
  entrelacée au lieu du domaine NTT complet ; tout encodeur de clé doit la
  produire (`pack_key(subring_key(h))` dans `model_ntt8.py`), une clé en
  domaine NTT complet est refusée. La clé Falcon-1024 change d'ordre de
  champs (vecteurs régénérés).
- Le noyau est à ~35 opcodes par mot ; ce qui reste du coût du produit est
  dans les couches alignées (six ou sept de chaque côté).

## ADR-014 — Un seul sampler pour les deux vérifieurs, Falcon-512 sur l'analyse de bornes exacte

**Contexte**
Après ADR-013, le profil par fonction (py-evm, `pythonref/profile_evm.py`)
donnait pour Falcon-512 : permutations 297 k, sampler 91 k, produit 76 k,
norme de s2 12 k. Le sampler de Falcon-512 datait du vérifieur à quatre lanes
(quatre candidats par groupe, un `switch` par groupe, quatre `mod`), 178 gas
par candidat ; celui de Falcon-1024 (ADR-011, seize candidats sur champs de
16 bits, sans branche) en coûte 72. Il prenait s1 en lanes de 32 bits
(3q + 6144 − x), le second en champs de 16 bits (2q − x) : il fallait la forme
compacte en sortie du produit Falcon-512, donc des lanes < 2q après le repli,
ce que le schéma de biais fixes de `gen_ntt8.py` ne garantissait pas (< 3q).

**Décision**
1. `hashToPointNormS1c(salt, msg, helper, s1c, n)` dans `ZKNOX_falcon_core8.sol`
   sert les deux vérifieurs ; les deux produits rendent la forme compacte
   2q − x. Un seul sampler à maintenir et à modéliser (`model_sampler1024.py`
   rejoue n = 512 et 1024).
2. L'analyse de bornes par coefficient de Falcon-1024 (`sched1024.py`) devient
   `sched.py`, paramétrée par n ; `gen_ntt8.py` en tire ses biais et ses
   réductions (deux Barrett de sommes au lieu de cinq −4q conditionnels, pas
   de Barrett après le noyau), et la sortie du repli est prouvée ≤ 1,435q.
3. La vérification des champs de clé se fait dans le noyau, qui lit chaque
   mot de clé : `falconProduct8` et `falconProduct1024` rendent `badKey`, le
   cœur rejette si non nul (le résultat est alors sans signification, et il
   n'est pas utilisé).
4. `verify` prend ses tableaux en `calldata` et les copie par `calldatacopy` ;
   l'ABI ne change pas.
5. Les KAT NIST sont la référence des deux vérifieurs (ADR-008 étendu à
   Falcon-512) : `gen_falcon_vectors.py n` décode les 100 vecteurs de chaque
   fichier `.rsp` en entrées du vérifieur avec la norme exacte, les tests les
   jouent tous, noble les re-vérifie.

**Conséquences**
- `ZKNOX_falcon8.verify` 506 459 → 446 992, `ZKNOX_falcon1024.verify`
  857 185 → 845 839 ; 179 tests.
- Hors permutations, il reste 135 k sur Falcon-512 (sampler 37 k, produit
  76 k, norme de s2 12 k) et 271 k sur Falcon-1024 ; les permutations
  (17 × 33 k, 9 × 33 k) sont les deux tiers des deux vérifieurs, et leur
  nombre est fixé par la spécification.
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
   `ZKNOX_falcon8` et `ZKNOX_falcon1024` change.
6. Le contrôle ne repose plus sur les seuls états aléatoires :
   `check_keccak_helper.py` prouve les fenêtres valides sur le bytecode, et
   `--rounds` vérifie chaque tour séparément (degré 2 au plus sur le bytecode,
   état après chaque tour sur 2 000 états).

**Conséquences**
- 28 227 gas par permutation (−14,0 %), helper de 23 062 octets, code hash
  `0x3e4c343b…925c2fc0` ; `ZKNOX_falcon8.verify` 447 047 → 405 629,
  `ZKNOX_falcon1024.verify` 845 839 → 767 605 (KAT 0).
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

## ADR-016 — Helper Keccak-f[1600] diagonal appelé en lanes propres, normes par produits complémentaires

**Contexte**
Après ADR-015, une permutation coûte 28 227 gas par l'entrée résidente et les
permutations restent le premier poste des deux vérifieurs. Le générateur
ML-DSA d'ETHDILITHIUM (`perf/dot-kernels`, 5490308) porte une permutation dite
diagonale, issue de la PR #615 de pq-ratchets (MIT) : 21 811 gas sur des lanes
propres. Sa représentation interne n'est plus la forme à quatre copies, donc
garder des lanes répliquées à l'interface ne rapporte plus rien (22 737 gas
par l'entrée 801). Par ailleurs les deux normes du vérifieur repliaient chaque
champ sur |z| avant de l'élever au carré, et les contrôles de plage masquaient
chaque mot deux fois.

**Décision**
1. `test/f1600_zknox.hex` est généré par `pythonref/gen_keccak_diagonal.py` :
   23 833 octets, code hash
   `0x00f497d8e04ceac8ae4430fb0b09a92b890b5bd49526c3d11510987d9c7beeab`. Les
   trois entrées gardent leur sens : 800 octets, 25 lanes propres ; 801,
   25 lanes répliquées ; toute autre longueur, SHAKE256 du calldata sur 136
   octets.
2. Les vérifieurs appellent l'entrée 800. L'état est 25 mots d'une lane,
   l'absorption n'applique plus REP4, le sampler assemble quatre lanes par
   décalages. Les fonctions de l'entrée 801 restent, pour le test qui compare
   les deux entrées au helper Fireblocks.
3. Normes : avec H = 6144 et z centré, z² = H² − (H + z)(H − z). La norme part
   de n·H² et retire le chiffre 7, en base 2³², de la somme des deux produits
   des champs contre leurs paires renversées. `_s2NormWords` sert les deux
   tailles.
4. Contrôles de plage de s2 et de la clé : `or(v, v + (2¹⁵ − q))` accumulé
   sans masque, bit 15 lu après la boucle. Le sens ne change pas : un champ
   ≥ q fait rejeter.
5. ABI, sel, bornes, formats de s2 et de la clé inchangés. Aucun test n'est
   modifié.

**Conséquences**
- `ZKNOX_falcon8.verify` 405 629 → 340 168, `ZKNOX_falcon1024.verify`
  767 605 → 645 502 (KAT 0). Sur les 100 KAT en transactions, exécution
  moyenne 741 974 → 600 725 et 1 106 582 → 908 075.
- Troisième helper lié par code hash : helper et vérifieurs se déploient
  ensemble. Création du helper : 5 130 466 gas (4 959 769 avant). Marge
  EIP-170 du helper : 743 octets.
- Le cœur du helper est du code tiers sous MIT ; les attributions sont en tête
  du générateur. Le contrôle fait à l'intégration est le mini-EVM (1 666
  états par entrée, 287 longueurs SHAKE256), la comparaison forge au helper
  Fireblocks et les KAT. La preuve symbolique annoncée par ses auteurs n'a pas
  été rejouée.
- `pythonref/gen_keccak_helper.py` et son contrôle des fenêtres valides ne
  décrivent plus le helper courant : ils régénèrent celui d'ADR-015.
- La marge restante notée par ADR-015 (interface à copie haute seule) est sans
  objet, la représentation ayant changé.
- Le sampler reporte toujours les lanes en reste d'un bloc sans les lire en
  groupe court : une permutation de plus que la définition quand la sortie s'y
  termine (2^-54,6 en 512, 2^-32,4 en 1024). Ce comportement précède cet ADR.

## ADR-017 — SHAKE256 à quatre voies avec indice de 600 octets, clé dans le calldata ou préparée

**Contexte**
Après ADR-016 la chaîne de 8 ou 9 (512), 16 ou 17 (1024) permutations reste le
premier poste. Une permutation à quatre états par mot existe dans ETHDILITHIUM,
mais Falcon n'a qu'une seule chaîne SHAKE256 par signature : sans indice, rien
ne s'exécute en parallèle.

**Décision**
1. L'appelant fournit trois états intermédiaires de la chaîne (600 octets). Le
   helper `f1600x4_falcon` recalcule les quatre morceaux ensemble et compare
   les 4 800 bits. Aucune hypothèse n'est ajoutée.
2. Quatre contrats : `ZKNOX_falcon{512,1024}_shake4x` (clé dans le calldata,
   rien de stocké) et `ZKNOX_falcon{512,1024}p_shake4x` (clé préparée dans un
   contrat SSTORE2, avec K et zeta K). Les contrats existants ne changent pas.
3. s2 est lu du calldata en champs de 12 bits. L'étalement, la norme, le
   contrôle de plage et la première couche NTT sont une seule passe.
4. Deux helpers, Osaka et Bogota (EIP-8024). Le constructeur lie l'un des deux
   code hashes.

**Conséquences**
- Reçu moyen sur Osaka : 372 960 → 291 195 (calldata) et 275 331 (clé
  préparée) en 512 ; 711 907 → 536 535 et 502 007 en 1024.
- Nouveau format de signature et de clé, décrit dans `doc/falcon4x.md`.
- Pas de preuve Lean ni d'audit. Marge EIP-170 du helper Osaka : 162 octets.

## ADR-018 — Falcon-512 sans indice sur deux noyaux générés

**Contexte**
`ZKNOX_falcon8` paie un appel par permutation et un sampler en Solidity, puis
une arithmétique de Montgomery à une réduction par produit. ADR-017 a réduit le
coût de la chaîne SHAKE256 au prix de 600 octets d'indice dans la signature.
Il manquait la même chose sans rien demander à l'appelant.

**Décision**
1. Deux programmes EVM sans stockage, générés en Python : `h2p512.hex`
   (absorption, permutations et rejet, un seul appel) et
   `falcon512_kernel.hex` (NTT, produit, NTT inverse, normes et contrôles de
   plage, sans branchement). Ils reprennent pour n = 512 la construction de
   ceux de la branche `falcon1024-verity`.
2. Un contrat hôte `ZKNOX_falcon512` qui contrôle les longueurs et fait deux
   appels. Le constructeur lie les deux code hashes.
3. La clé et la signature sont celles de `ZKNOX_falcon512_shake4x`, sans les
   600 octets de l'indice.
4. Un appel de noyau qui échoue provoque un revert, jamais un refus.

**Conséquences**
- Reçu moyen sur Osaka : 372 960 → 306 739, contre 291 195 avec l'indice.
- Trois bytecodes à déployer au lieu de deux. Marge EIP-170 du noyau
  arithmétique : 320 octets.
- Le bytecode des trois programmes est prouvé en Lean contre la spécification
  de Falcon (`lean/README.md`). Pas d'audit.

## ADR-019 — Falcon-1024 : noyaux générés hors solc, arithmétique en phase à virgule fixe, fonctions de mots Verity

**Contexte**
Après ADR-016, `ZKNOX_falcon1024.verify` coûte 645 502 gas (KAT 0) : environ
455 000 pour le hash-to-point avec la norme de s1, 164 000 pour le produit,
21 000 pour s2. La branche `mldsa-verity` d'ETHDILITHIUM (V22 pour ML-DSA-65,
V23 pour 44 et 87, 742604e) a changé de construction pour ML-DSA : un hôte
Solidity qui garde l'ABI, des noyaux sans état écrits directement en bytecode
par un émetteur Lean, un cœur Keccak-f[1600] à sept mots d'état sur la pile
(V20), une arithmétique modulaire en phase à virgule fixe, et des fonctions de
mots écrites dans l'EDSL Verity de LFG Labs. Rien de cela n'existait pour
Falcon. La demande est de porter ces améliorations à Falcon-1024 en utilisant
Verity.

**Décision**
1. Un contrat à part, `ZKNOX_falcon1024_verity`, avec l'interface, le sel, la
   forme de clé (sous-anneaux X⁸ − ζ, ADR-012) et la décision de
   `ZKNOX_falcon1024`. Celui-ci reste en place et sert de référence
   différentielle.
2. Trois noyaux sans stockage ni appel externe. L'hôte pose un cadre de
   8 192 octets et fait trois `STATICCALL`.
   - Hash-to-point (`test/h2p1024.hex`, 14 308 octets) : absorption et
     permutations sur le cœur V20, repris sans changement avec ses
     attributions MIT, puis lecture des dix-sept lanes du taux en cinq groupes
     de candidats de 16 bits, rejet au-dessus de 5q, flux écrit à rebours. Le
     noyau ne permute que si un bloc est consommé et qu'il manque des
     candidats.
   - Direct (20 577 octets) : plage et norme de s2, six couches NTT en deux
     passes radix-8.
   - Inverse (20 136 octets) : plage de la clé, septième couche, produits
     modulo X⁸ − ζ par `MUL` et `MULMOD` par 2²⁵⁶ − 1, NTT inverse, puis la
     dernière couche fondue avec le facteur 1/128, le point haché et le
     décalage H dans une seule somme de phases, et la norme.
3. Arithmétique en phase pour q = 12289 sur huit lanes de 32 bits : un produit
   par w est une multiplication du mot par ⌈2³² w / q⌉, les sommes de produits
   sont des sommes de mots, et une récupération rend huit résidus par un
   `MULMOD`. Elle est exacte quand l'erreur D d'une lane vérifie
   (2¹⁴ − 1) q ≤ D < 2³². Un groupe radix-8 prend 22 produits par constantes
   et 8 récupérations, sans réduction intermédiaire. Montgomery R = 2¹⁶
   (ADR-005) n'est plus utilisé dans ces noyaux.
4. Verity à deux endroits. Les 21 opérations de mots sont des fonctions de
   `verity/Words1024.lean`, compilées en Yul par Verity (pin `ab64f5c`), avec
   8 lemmes locaux. Le bytecode vient d'un émetteur Lean direct
   (`Emit1024.lean`), comme `Direct87.lean` pour ML-DSA-87, qui borne D avant
   chaque récupération. `Check1024.lean` exécute les octets émis sur des mots
   symboliques et exige l'égalité, mot rendu par mot rendu, avec la
   composition des fonctions Verity ; les runtimes ne sont écrits qu'à cette
   condition, et les bornes sont recalculées depuis cette description.
5. Le noyau hash-to-point est lié par code hash, comme les helpers (ADR-002).
   Les deux noyaux arithmétiques sont créés par le constructeur à partir
   d'octets passés en arguments et contrôlés par leur code hash : en littéraux
   Solidity, le pipeline IR les stocke mot par mot et le code de création
   atteint 49 642 octets, au-dessus de la limite EIP-3860.
6. Un appel de noyau qui échoue fait échouer `verify`. Les noyaux n'ont pas de
   `REVERT` : la seule cause est le manque de gas sous la règle des 63/64, et
   une signature valide ne doit pas être rendue invalide par un plafond de
   gas.

**Conséquences**
- `verify` 645 502 → 528 592 (KAT 0), 654 220 → 530 565 en moyenne sur dix
  KAT ; 100 KAT en transactions, exécution moyenne 908 075 → 756 291. Dans la
  trace du KAT 0 (514 818 gas), le noyau hash-to-point pèse 368 399, les deux
  noyaux arithmétiques 135 956 et l'hôte 10 463.
- Trois comptes de noyau touchés au lieu d'un helper : 5 200 gas d'accès froid
  de plus par transaction, compris dans les chiffres. Création
  12 373 434 gas contre 9 640 856.
- Le nombre de permutations est celui de la définition : l'écart noté à la fin
  d'ADR-016 (une permutation de plus avec probabilité 2^-32,4) ne concerne pas
  ce noyau.
- Depuis le 2027-01-01, le bytecode des quatre programmes est prouvé en Lean
  contre la spécification de Falcon (`lean/Falcon1024v`, `lean/README.md`). Les
  quatre points qui suivent décrivent les contrôles propres à `verity/`.
- La comparaison avec les fonctions Verity est un programme lancé par
  `lean --run`, pas une preuve vérifiée par le noyau Lean. Elle repose sur le
  compilateur Verity, sur `Symbolic.lean` et sur la sémantique des opcodes qui
  y est écrite. Elle est insensible à l'ordonnancement de la pile et de la
  mémoire et à rien d'autre : `Mutate1024.lean` change un octet à la fois et
  chaque changement doit être refusé (200 sur 200 par noyau).
- Les bornes valent pour les entrées que les noyaux ne signalent pas (champs
  de s2 et de la clé sous q). Hors plage les normes rendues sont quelconques,
  le drapeau est non nul et l'hôte rejette.
- La structure d'indices des passes est établie par les tests contre la
  référence scalaire et contre `ZKNOX_falcon1024`, pas par la comparaison
  Lean, qui la prend dans la description.
- Le noyau hash-to-point est généré en Python et contrôlé par exécution
  seulement (mini-EVM contre SHAKE256 sur 105 entrées, différentiel forge).
  Son cœur est du code tiers sous MIT ; la preuve symbolique annoncée par ses
  auteurs n'a pas été rejouée, comme pour ADR-016.
- Deux chaînes d'outils de plus pour régénérer : Lean 4.36.0 par elan et le
  dépôt Verity au pin. Les fichiers générés sont versionnés, `forge test` n'en
  dépend pas.
- Les noyaux utilisent `PUSH0` : Shanghai au minimum, le projet compile pour
  Cancun.
