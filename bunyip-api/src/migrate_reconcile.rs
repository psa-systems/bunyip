//! Migration-checksum reconciliation for in-place edits that would otherwise
//! crash-loop startup.
//!
//! Two incidents have required this seam so far:
//! 1. Commit `9c082eb` ("fix(migrations): close data-integrity gaps and gate
//!    version collisions") edited 11 already-applied migration files in place
//!    rather than renaming or re-versioning them.
//! 2. Commit `9ad26651` ("chore: remove tracker references and internal names
//!    from tracked files", 2026-12-10) scrubbed tracker-ref prose from the
//!    comments of 78 already-applied migrations. SQL unchanged, but sqlx's
//!    checksum covers the full file bytes.
//!
//! sqlx records a per-file SHA-384 in `_sqlx_migrations` on first apply and
//! recomputes + compares it on every subsequent start, so any database that
//! had already applied the originals fails startup with `migration <version>
//! was previously applied but has been modified` and crash-loops until the
//! recorded checksums are reconciled. (A developer OP went dark for ~24h on
//! the first incident; the staging bunyip-api crash-looped on the second.)
//! See the issues and `bunyip-api/migrations/README.md`.
//!
//! This heals ONLY the affected rows, surgically: for each known
//! `(version, pre-edit checksum)` pair, if the recorded checksum still equals
//! the pre-edit original it is rewritten to the current embedded checksum so
//! the immutability check passes. The `AND checksum = <original>` guard makes
//! the update idempotent and population-safe:
//!
//! - DBs that applied the originals (recorded == original) are healed.
//! - DBs freshly migrated after `9c082eb` (recorded == current) are left
//!   untouched (`rows_affected == 0`).
//! - Any genuinely-unexpected edit (recorded == neither) is left untouched, so
//!   the ratchet still catches real mistakes on these versions.
//!
//! IMPORTANT: this only unblocks STARTUP. It does NOT retro-apply the DDL guards
//! that `9c082eb` added to a database that already ran the original bodies; a
//! row marked applied is never re-run. Delivering those guards to already-
//! migrated data requires forward-only migrations and is tracked separately.
//!
//! One of those un-retro-applied guards
//! (`application_entitlements_source_check`, added in place to
//! `20260605000010`) IS delivered here, by `backfill_entitlement_source_check`
//! below, because the usual forward-only path is blocked: the migration that
//! needs it (`20260802000010`) is the one that fails on databases lacking it.

use sqlx::migrate::Migrator;
use sqlx::PgPool;
use tracing::{info, warn};

static MIGRATOR: Migrator = sqlx::migrate!("./migrations");

// SPEC-9.4.3
/// `(version, pre-edit SHA-384 hex)`. Only rows whose recorded
/// checksum still equals this original are reconciled. The replacement value is
/// taken from the embedded migrator, not hardcoded, so it stays correct if a
/// listed file is ever touched again.
const LEGACY_CHECKSUMS: &[(i64, &str)] = &[
    // BUNYIP-79: in-place edits by commit `9c082eb` (fix(migrations): close
    // data-integrity gaps and gate version collisions).
    (20241230000014, "fad39fb3656fd2cc6f1e2fb5fcd8d4ac008d970dd16d356252a3744790fd954ed3b3146f4cdbdea4add856a724c05cd9"),
    (20241230000017, "31faddfdffa04e5a2b318078dc3760a65101ca01e059f99031ab25f62e83d269fcca12af524066e39d843a122668b5fc"),
    (20260313000021, "fe758aa402cf20c74c080d353ea17f4f8ce59efd0fb871d4007d3178e8a1b2cbe0baaa4eb383aa9766465792fe388d6a"),
    (20260319000025, "e22c60e6c8a9a572c341b933d5c14c797a5125e69cb8faee4bfdbd8d8bfb7af992266365adafa6532e63f602b4a1cfc2"),
    (20260417000040, "b1d9250685ac0713e3c611d1543b953e5e5d92684254f401dcac2b8c021fe3e01a7a87b8ed14c184ed8d11eed7c4e315"),
    (20260417000041, "eeabf66beb4eacd5facf23d8c796b49d2074073db55fc0b8734a44374f42aa3f02867435b0ec815cff7578444c3609d5"),
    (20260417000042, "d6b8b6e871c334b30199729c52ac6cb6c694f4ad1c2d80c9dbcae055229ea9b0b276361097679f94573ddcd7df4d1b7f"),
    (20260429000045, "65feb61908e7a4d0e8a128f5faed23264ad18c159ef64554bc8e5ebb1461ba57a03e86bca2a8e69d32230014e58fb1df"),
    (20260502000048, "7def758bb5f82900f679b9acd796eaaf0d8c22f5042a4322b6e57efaed0b1063434879ab08d05beb1dc73b74a881269c"),
    (20260602000050, "1b105a3b6cf5401bb7329fb7d29003b1e52c363ad008e1a21be6d2bd8cd5686df30fd6ddf4ab13ad381757b6feacbe6b"),
    (20260605000010, "14fddc4a09df80aef5d7269d72f607f4fa5d829d374b72cfe62347b66765413c593dedee3a91e33a18cfd3a51a92bb04"),
    // Tracker-reference scrub (commit `9ad26651`, 2026-12-10). The comment and
    // seed-value edits changed the sqlx file checksum on 78 already-applied
    // migrations. A database healed to the post-BUNYIP-79 state records the
    // `before` value listed here; the reconciler rewrites it to the current
    // embedded checksum. Four versions appear in both batches; both UPDATEs run
    // and only the one whose `before` matches actually heals, so the ordering
    // does not matter and a DB can safely be on either prior state. Mirrors
    // the one-shot `scripts/update-scrubbed-migration-checksums.nu`.
    (20260417000040, "5e620f65d78348c962aaa952fb36947995880528a78d56182a0e89bd8a9c9b477d04ba1b42cce1ddb812870d1eec423b"),
    (20260502000048, "6bb3d91d625e7538f872fbab5bc97e80b2984b67cf7bd03bcb907ad2ea48dae3da5cdcb9d7c1415589e417f258c0b092"),
    (20260601000041, "16733a9e7c9006f0602fdda187c5dd7224e51944b6c48aa1eee8ca8f870df887afe488e4ddc02ee80b52332e32ae3122"),
    (20260602000050, "6cb22db653e1253bf4e840c5039e848d62c7b035cd9558b9370c4197f8092bb5a3c6f18d236a5d7d514ae7dd223c2240"),
    (20260603000010, "9d022cc8aefd463ae8dac379414193c897122a56357f3a2cbb5402f1a719e25a7fdf2ce6f6ab16bedf6feec8367a3984"),
    (20260603000020, "50b28358404ffee9e784ef1a646a1f9a961cf5abdfe2a66dd548edb631c989bfa95574abd08726c15c8c0cf1aa957ffb"),
    (20260604000010, "f522ecb884e4e057d1d6dfd08564a891d43d4649168927d90836adbb097c24eb39514414aa5a6279aa8ec7863cffe89d"),
    (20260605000010, "aee9ee36eb144bb21cc0666a984d0c639d01108dc3379ad6c7dae485887f7c52f9ccfe9a020faee00c48b0ff7fb0dd6a"),
    (20260611000010, "b04436b9e13b13db6395c785fa78178e50e8c10f0cda6d5bc18c9aa723891f77668e4579e6d525fc3fc437077372b78c"),
    (20260612000010, "3aa41c825343b90cdde05655bbaa3eb46a9b2e8b764fa8f8d2fb6528881d641c9059dc11a815f5ecfd83aad98fd45c5c"),
    (20260612000020, "4386633b7c79e82724688115bc36b5018c8f85badc0827d1e42ad76036227726a246f2b76a97e0184aebc40a858f484a"),
    (20260612000030, "36bb612fab70b7c05cc5b54e4dc26b0e98e8c82bf588f7ddcc4a0fdc8614a9603c3db50dd7cd93cf000af0a731dff0f8"),
    (20260614000010, "038c667a59fc0b088ef57b95decba301e558363b665cf2e1ea44c1f21ba5d2f9002ddfca84b9f2143dabf263b09872fc"),
    (20260617000010, "f920940d305b86cc8848d23f3496f65cccc0c58dbe7260cc4d37ef92ca874b4b98f7cda1e4d4b96cb4e3a429ba6a49ff"),
    (20260618032217, "64a6a7e7d948abdab045e115f846aa2fb79fabc90542cf6d2d1ad806f0a035ea88016a61b2ddc19e51443defbf09b93e"),
    (20260618061153, "c7b9a68a4cd7a89b6a58599e2c5d819e5de57e33d5a0ab3cdf8ae8cec965841f0e539014aa7fd4fe02690e1d111c22c5"),
    (20260618073849, "77282dc9f620f2f8109915750dac9c6e3695d5f1c7243fe36187460f4e5d3fc5c5fa775c06820e4c25456fd05c23581d"),
    (20260618073850, "12d130f7076b7ce09d8ec2e5103d1293f77cbcd05d181a19492d98136f9205b8771e4fa222e2f715a21c39afe6e1ff67"),
    (20260625000010, "05cf1f7c53de716898321b12b9355004ffd07b88a7a0b0de5102171b38773fbf404a1cdf1124829676a7acdf61f92476"),
    (20260625000020, "67c973d6b7457edbc39ed92ecfcc52d063c3204355e531aff6e1e15af623ac73bdd4ff44bbfd5c4f35a77111a59fb162"),
    (20260626000010, "fc1fbe2ef870e7d299b916ed1cb6683d5a63e23a41a38f49ffaaaed34b05b60dec7481753acd5821e2127a45d4f4f99f"),
    (20260629000010, "c11728507a36f3a2856e20cc6ce50f518d540ff0ff583ba95d0e27c3f0d41467f400ae5f4b66b414d58f392c8c58cf7d"),
    (20260701000010, "a6e6f2faa076f66c52b8cc1f46348f427e4a8289e287dcc14b3896e60ab6335e1e035a616d5cbe3353191f1be0e984fa"),
    (20260701000020, "23cc8bbad73b129f9c3a650dabafdd58689be4693ae7e3f21899a4d7b91d8d7a5eba9cf08f8da26a5219c705c08fd67b"),
    (20260702000010, "9c0c85ba243cf6d52fd5db7ad2181cdf88ba3c3ffa97f8d53df2a5687f42cd93f8dbe5c76fb92dcd0852d976616104c9"),
    (20260703000010, "70af5d332bd4a1f78760d8f3a348eec15d2ba786270eed8978be0d44ef5336a24713b6f287cf0bf0ab2749b9a484b299"),
    (20260708000010, "552b39da2536f6c9758c8d8ce4ea998a9e15db6f8d96691873e024f62deb003d655271f1b90dbc06b002ffe26283aa03"),
    (20260708000020, "b9bdd55b890a0005449fb2781d10d421994d906d8d3bd09c028247363d682af078a812be3dc9edb75fc3dd36bf2969ac"),
    (20260708000030, "acb5d9d5d89785ac828ae9fa4818deda05e839b061e1715adabbd5e9bb1c2daa2fca8ab47ed543664016454caeb5bea6"),
    (20260710000010, "6ed1e019049f5d51ecb44d6c7668e5ca1b35ab08370bc75c13861d62b2adfcbb81eda0461055b952c82c2892817e3fa4"),
    (20260710000030, "ae76a7e9980e66338af4ed210a4ec27abe44830410befd6f6c5a2c2d86ae9239a677b8661172dc9459eef39c06df092c"),
    (20260713000010, "09d2b9dc33e2d71e68b2800b9027a37d3ef4886bee9e57b0cfe9f7c932236c535602a53c3cd644240615ede3311e767a"),
    (20260713000020, "d4ed7cdb8eb0b6d40f8f3915d659f2932cc16815528623b17dad6843484e22cf1f2c3444da52cd65fb9efe7aaa7e2643"),
    (20260714000010, "74841cd513719533c29d015717262f56583e16f9e998f39056cded858d7cc657047af1c7cd6bac3e1cb198e4aab78c1a"),
    (20260715000010, "1f845cd9148fc2118f0073becb08a6e0625251f92b9a7423746b50f5da5357be87bf3d72402ed7005ff1d00011066d73"),
    (20260715000020, "f1f2f7bdf5e2d8cd8f4256153bf07115c29eea49c9d0a69899ebb391f4b4522c04a6d8a06a4dc0d34ec48739ad47fa6d"),
    (20260716000010, "084b04e1cfba307edc567da7d8d35d15e47a5c12d1720ce9363da96190a062d9f98e8f2d92b27bfed7fda89e9f0b8b37"),
    (20260720000010, "813b405cdd9cba30289f41f1d11ee160a2b732fbd9ba72b864aebd1ecfc1f574d312e404c460acd8a52b542e6f86dae5"),
    (20260721000010, "f31143aa1dd32bb6d68402525478c0ca95f53e5e7b8a233d21562f1ec44c4b6f49ae3d730df191069c7e2c5443fce6b5"),
    (20260721000020, "69f5e968fe973dfde03596139a1520e3f7cd804b0c2cad20f339f78aea29529677870fcd1c357d07647a1d21da244b01"),
    (20260721000030, "3c6072642a6ce178278487278a2f069615b06a8bf4334d1d6e94ad22f9c12de6e7def142704ebc397c9a14ecbc4d1c72"),
    (20260728000010, "a7398a86cbdc55fdd2712a1e5807a9aec2267ab0e5e0de5e3b986b8b771fac0c05cbd0a6180a2f487ca343a20f93db85"),
    (20260729000010, "af7354cb0b560b4e16ca23f36c49c9f8e9900386b4c7704954fc3a0636c44af43a0d720b8d224dc74aaf377985f31af9"),
    (20260730000010, "fc2563414134d34dbf81261e6e8d9f167dfc0260db570e03153f59ae6ec2620c8e4ad74b9ff4326fc40d482975d756ce"),
    (20260731000010, "09642fbdfc7cac3ad246c0250df482625f760a744aca483c927038e494bd9e5e1f67b46965fd1f1f6712f5b081699ab0"),
    (20260731000020, "0f656583c38b24b4299a50d4cea3f092d0494f2c8f52dafac5ddb6cd8ecb0b13d103017ac58b2502cd3a5278b579017e"),
    (20260802000010, "b9aa38444ad80c71121a665f2ff6bc6b2d2e4b453b4f2e403bdebc964304acc6478849c8cb7e251baaf27aa5e94c2319"),
    (20260804000010, "b6cc7f30cd42d73b633d99a9d11cad93da333afff183507a4e3b0f115d7438186c651b7c323eede192a206b3878406f4"),
    (20260805000010, "d662eb2237a9ce896f246abd558b179aba15f3caabb86304350b665e20c455878b57694773976c8c60f4e535d2120450"),
    (20260805000020, "6ab68982df8656568788fe1c611f3785385f0114742a510527d7209ffb3196fc840c2fd26f4f27127e5fa1a9da148329"),
    (20260805000030, "798189432d37c36e7de7a0332e1f48e428d5b88dff5b85e108c4110b5fc713b40955892bd7d1a373962f60a370c414d2"),
    (20260812000010, "fc7b93a01af86963e09785f167555442ece705bff7fd8dd39561b30b7d8fd7db3ad94dd5bd5c222fa40163024d958f28"),
    (20260812000020, "57846ff84f039b5da14e74b4042c030969a7b98878c61ede46fe387b48b210ed16b00d7bed1e8c4db694e12d0125d8fb"),
    (20260817000010, "743fc78d60a62b9b8d16e3071e8e09a18f3550d64fc310d2a34fe4e0c2b0f909eab36136588deb102d091a8d04982d9c"),
    (20260818000010, "004166a81e92e9feb6f75597692684713a0bfcffbafac8cd7a1ed80af92e3cc7aaf9926bb9d5546ef5bdcb303dd9d32f"),
    (20260818000020, "0e5b67200bd1150388d3952977b647abe4da4554ca849079c543ea15ed8195b0f6087deaea8935e9432f8054d1e6ba97"),
    (20260819000010, "064d010b184d1bd5e9181153290cc378612156b166cf68b23cfa9feee70276858e271bacdf7427c0216ec006474c0e0e"),
    (20260826000010, "8fdc4d480a917cf329639f22d9caffa3f1ddd03a9329b8f62ccd08ba2446d95e359ed3e3f9d211494513a94e04b96539"),
    (20260831000010, "16d96f5ec88e06802f4070f167382b620e86fcb5fc03ca8a66291713a99cd0774ae6afff8c6e979cf32e7bc7cec6d1a0"),
    (20260919000010, "fb72e1d0805117efd327bb757e9352256d88b994edbab7e9c7d591adc2fc345f358e8673bb59bdb5b924e073e18244fe"),
    (20260926000010, "801e3874470fc176a08dcb46d8c4c350cfc4205d700727731b0e36c2117ad9cc2b8c53430aace42bc97cccac07d20036"),
    (20260926000020, "bcb13ae95f56aeb95f2fdac65f070af8857ce98060a7bd088e1f53302e0936a231c47142e17cbdbe88a0ccadf64a567c"),
    (20260926000030, "dc44045e2c0842aaef0037caaa5f36a0ec7112c805a0438930c3b96d186a3fb378aae3b03b4c6c7f8278b09409e056c1"),
    (20260926000040, "d6fcd9af18f2b4e642491cd5ea8b1e83faeabbdcbca0c98200147a32b1728b0f12b6e6fac58dccb3d406ec8963af5d8d"),
    (20260930000010, "01b624184adb885d4f55278b1170391031b4fc0508e8906be1914a232e6973db2db3a69156a5d9263bdc1eff02a9fc0b"),
    (20261007000010, "9ec3ac1bfa5928b53bbb2f68463297a5d24d1102e68af4e33595ffac7bbd3f28b48b68246688bf3364f9517053b98c00"),
    (20261020000010, "bfddc6add6b3e3c355e4a96c6dd17083f14c6588e448b113eb7e92f321068a4bd0ae3e2d29840063e23c0a69c97e5f6e"),
    (20261020000020, "9391f0eff59460449ae70fc417f28282e509af033b1dae7d761829966ba4206119f42f42d8f5c3ca395b19a1a480e634"),
    (20261027000010, "a020437fc745c5c094b01da16da116bafc29a1830c4d347828a56a17b0ec4a330fc9c07d03e0f81b4f7efa4df56e2073"),
    (20261028000010, "98a71f7c14e26eb51c75908d010443dd023d2acd4ee83d927b1fc9f76fcddffe1d6054dda9159cc1562ecbccc11244b7"),
    (20261028000020, "00dc357c390c5faab526ed1bbf7bc4b2fe9c4fb5a6ff490009a7f3811f210f5a8b69363a30a92ca308634ddf7d73e5f4"),
    (20261028000030, "9cc56090b7a74eebf19ff9cdfd672fe8c215e8e6e4e19b316c400a4e184ede5bd66ff3a81eaf49702edd289726b0d431"),
    (20261029000010, "d5ec729ef7314955e9383a5344003ef65c3c72fb4fa3ae74e36abcee2eeb86de0bd5a5054fb66df135dc210a3548ba41"),
    (20261114000010, "70d0e3a445e17432f88e8fe0342af7b851ff6ac47b153265ae9f256a0d506e428ea169a72455fd706f5a108ee1deb301"),
    (20261120000010, "fe156785f49865d1a2ac3a187aeddb9642e5e3473610bb8e0ec7c3d5616118903e2861a2ef082caf70dd04420ea8f74c"),
    (20261120000030, "c3d04d8815e3391c05109693a9b91d96adda4d1a3040136a8a851d8d61a4c5eb61e70a823232d9b7e24f6fa76ea78a0c"),
    (20261120000040, "c9e97858c9fccf339dc63679358541f3bc6a355035c1d0494fa24b6c1896cae304f58c4579987c0279a05c7189702ac4"),
    (20261120000050, "f901703eecbe24fe08630e0315ea64b405293f13234a7d56a406c003a59e6ff37de6934e5d50193b5e47ca497c630946"),
];

// SPEC-9.4.2, SPEC-9.4.3, SPEC-9.4.4, SPEC-9.4.7: must run before the migrator
/// Reconcile the in-place-edited migration checksums. Safe to run on
/// every startup: it is a no-op once healed and on freshly-migrated databases.
/// Must run BEFORE `Migrator::run`, which is where the mismatch would abort.
pub async fn reconcile_legacy_migration_checksums(pool: &PgPool) -> Result<(), sqlx::Error> {
    // A fresh database has no ledger yet (the migrator creates it). Nothing has
    // been applied, so there is nothing to reconcile and the UPDATE would fail
    // on a missing relation.
    let ledger: Option<String> = sqlx::query_scalar("SELECT to_regclass('_sqlx_migrations')::text")
        .fetch_one(pool)
        .await?;
    if ledger.is_none() {
        return Ok(());
    }

    let mut healed = 0u64;
    for (version, original_hex) in LEGACY_CHECKSUMS {
        // The current embedded checksum for this version (the post-edit hash).
        let Some(current) = MIGRATOR.iter().find(|m| m.version == *version) else {
            warn!(
                version,
                "legacy-checksum reconcile: version absent from embedded migrator; skipping"
            );
            continue;
        };
        let new_checksum: &[u8] = current.checksum.as_ref();

        let result = sqlx::query(
            "UPDATE _sqlx_migrations \
             SET checksum = $1 \
             WHERE version = $2 AND checksum = decode($3, 'hex')",
        )
        .bind(new_checksum)
        .bind(*version)
        .bind(*original_hex)
        .execute(pool)
        .await?;

        if result.rows_affected() > 0 {
            healed += result.rows_affected();
            info!(
                version,
                "legacy-checksum reconcile: rewrote stale migration checksum"
            );
        }
    }

    if healed > 0 {
        warn!(
            count = healed,
            "Reconciled {healed} legacy migration checksum(s) edited in place by 9c082eb; \
             startup can proceed. Note: this does not retro-apply those migrations' DDL guards to an \
             already-migrated database. See bunyip-api/migrations/README.md."
        );
    }
    Ok(())
}

// SPEC-9.4.5, SPEC-9.4.6, SPEC-9.4.7: must run before the migrator
/// Backfill the `application_entitlements_source_check` constraint
/// that migration `20260605000010` added by an in-place edit but that
/// `reconcile_legacy_migration_checksums` never retro-applies (see the module
/// note). Migration `20260802000010` widens that constraint to allow the
/// `'seed'` source with a bare `DROP CONSTRAINT`, so on a database that applied
/// the pre-edit 605 body (constraint absent) it aborts startup with
/// `constraint "application_entitlements_source_check" ... does not exist`.
///
/// A forward-only migration cannot fix this: `20260802000010` is itself the
/// migration that fails, so the chain never reaches a later one on the affected
/// database. Deliver the missing guard here instead, before the migrator runs,
/// exactly as 605 would have. Tightly scoped so it can only ever act on a
/// database stuck BEFORE `20260802000010`:
///
/// - no ledger -> return (virgin database; the migrator creates the schema in
///   order, and reading the ledger here would abort startup).
/// - `20260802000010` already applied -> return (never fight a future migration
///   that legitimately alters this constraint).
/// - `application_entitlements` absent -> return (fresh database; the migrator
///   creates the table and its constraint in order).
/// - constraint already present -> return.
///
/// Otherwise add `CHECK (source IN ('admin', 'stripe', 'backfill'))`; the
/// migrator then runs `20260802000010`'s DROP + ADD and widens it to include
/// `'seed'`. Idempotent: a no-op on already-migrated databases (802 applied),
/// fresh databases, and every boot after it has run once. Must run BEFORE
/// `Migrator::run`.
pub async fn backfill_entitlement_source_check(pool: &PgPool) -> Result<(), sqlx::Error> {
    // 1. Virgin database: the ledger does not exist yet (the migrator creates
    //    it), so nothing has been applied, there is nothing to backfill, and
    //    step 2 would abort startup on a missing relation.
    let ledger: Option<String> = sqlx::query_scalar("SELECT to_regclass('_sqlx_migrations')::text")
        .fetch_one(pool)
        .await?;
    if ledger.is_none() {
        return Ok(());
    }

    // 2. Already past 20260802000010? Never touch the constraint again, so a
    //    future migration that deliberately alters it is not fought.
    let applied: Option<i64> =
        sqlx::query_scalar("SELECT version FROM _sqlx_migrations WHERE version = 20260802000010")
            .fetch_optional(pool)
            .await?;
    if applied.is_some() {
        return Ok(());
    }

    // 3. Fresh database (or one stuck before 20260605000010): the table does not
    //    exist yet, so there is nothing to backfill and the `::regclass` cast in
    //    step 4 would raise "relation does not exist".
    let table: Option<String> =
        sqlx::query_scalar("SELECT to_regclass('application_entitlements')::text")
            .fetch_one(pool)
            .await?;
    if table.is_none() {
        return Ok(());
    }

    // 4. Constraint already present (post-edit 605 body, or a prior backfill)?
    let has_constraint: bool = sqlx::query_scalar(
        "SELECT EXISTS ( \
             SELECT 1 FROM pg_constraint \
             WHERE conrelid = 'application_entitlements'::regclass \
               AND conname = 'application_entitlements_source_check')",
    )
    .fetch_one(pool)
    .await?;
    if has_constraint {
        return Ok(());
    }

    // 5. Deliver the guard 20260605000010's in-place edit should have applied.
    //    Every existing source value is one of these three (the loader's 'seed'
    //    grants only exist once 20260802000010 has widened the constraint, which
    //    has not happened on a database reaching this branch), so it validates.
    sqlx::query(
        "ALTER TABLE application_entitlements \
         ADD CONSTRAINT application_entitlements_source_check \
         CHECK (source IN ('admin', 'stripe', 'backfill'))",
    )
    .execute(pool)
    .await?;

    warn!(
        "Backfilled the missing application_entitlements_source_check constraint before \
         20260802000010 (20260605000010's in-place guard was never retro-applied on this database). \
         See bunyip-api/migrations/README.md."
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    /// The allowlist must stay consistent with the embedded migrations: every
    /// listed version exists, every original hash is a well-formed SHA-384, and
    /// the listed pre-edit hash differs from the current embedded hash (i.e. the
    /// file really was edited in place). If a listed file is ever reverted or
    /// re-versioned, this fails and the stale entry must be dropped.
    #[test]
    fn legacy_allowlist_matches_embedded_migrator() {
        for (version, original_hex) in LEGACY_CHECKSUMS {
            let migration = MIGRATOR
                .iter()
                .find(|m| m.version == *version)
                .unwrap_or_else(|| panic!("version {version} not present in embedded migrator"));

            // SHA-384 is 48 bytes = 96 lowercase hex chars.
            assert_eq!(
                original_hex.len(),
                96,
                "version {version}: pre-edit hash is not 96 hex chars"
            );
            assert!(
                original_hex.bytes().all(|b| b.is_ascii_hexdigit()),
                "version {version}: pre-edit hash is not valid hex"
            );

            let current_hex: String = migration
                .checksum
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            assert_ne!(
                &current_hex, original_hex,
                "version {version}: embedded checksum equals the listed pre-edit checksum, so the \
                 allowlist entry is stale (the file was reverted or never edited); drop it"
            );
        }
    }

    /// Both reconcilers run BEFORE the migrator, so on a virgin
    /// database every relation they touch (the `_sqlx_migrations` ledger
    /// included) is absent and an unguarded read aborts startup. The first
    /// mention of a relation in either body must be the one inside its own
    /// `to_regclass` guard.
    #[test]
    fn every_pre_migration_reconciler_guards_each_relation_it_reads() {
        const RECONCILERS: &[(&str, &[&str])] = &[
            (
                "pub async fn reconcile_legacy_migration_checksums",
                &["_sqlx_migrations"],
            ),
            (
                "pub async fn backfill_entitlement_source_check",
                &["_sqlx_migrations", "application_entitlements"],
            ),
        ];
        const CALL: &str = "to_regclass('";

        let src = include_str!("migrate_reconcile.rs");
        for (signature, relations) in RECONCILERS {
            let from = src.find(signature).unwrap_or_else(|| {
                panic!("{signature} not found; a rename must be reflected in this test")
            });
            let body = &src[from..];
            let body = &body[..body.find("\n}\n").expect("unterminated function body")];
            // Comments name relations without reading them; SQL has no `//`.
            let code = body
                .lines()
                .map(|line| line.split("//").next().unwrap_or_default())
                .collect::<Vec<_>>()
                .join("\n");

            for relation in *relations {
                let guard = format!("{CALL}{relation}')");
                let guard_at = code.find(&guard).unwrap_or_else(|| {
                    panic!("{signature} reads {relation} but never guards it with {guard}")
                });
                assert_eq!(
                    code.find(relation),
                    Some(guard_at + CALL.len()),
                    "{signature} touches {relation} before its {guard} guard; a pre-migration \
                     reconciler must prove a relation exists before reading it, or a virgin \
                     database cannot boot"
                );
            }
        }
    }

    /// A version may appear more than once (a file edited in place across
    /// multiple incidents yields one pre-edit hash per incident), but the
    /// `(version, pre-edit hash)` pair must be unique so the same UPDATE is
    /// never issued twice. Both entries' reconciliation target is the current
    /// embedded checksum, so whichever `before` matches the DB's current state
    /// heals and the others are no-ops.
    #[test]
    fn legacy_allowlist_has_no_duplicate_entries() {
        let mut seen = HashSet::new();
        for (version, original_hex) in LEGACY_CHECKSUMS {
            assert!(
                seen.insert((*version, *original_hex)),
                "duplicate (version, pre-edit hash) ({version}, {original_hex}) in allowlist"
            );
        }
    }
}
