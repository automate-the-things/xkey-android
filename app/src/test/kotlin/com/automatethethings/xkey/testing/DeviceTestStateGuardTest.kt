/*
 * Copyright (c) 2026 Jeremy Hahn
 * Copyright (c) 2026 Automate The Things, LLC
 *
 * This file is part of xKey.
 *
 * xKey is dual-licensed:
 *
 * 1. GNU Affero General Public License v3.0 (AGPL-3.0)
 *    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
 *
 * 2. Commercial License
 *    Contact licensing@automatethethings.com for commercial licensing options.
 */

package com.automatethethings.xkey.testing

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule as JUnitRule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/**
 * Keeps the device tests away from the state of the app they run in.
 *
 * A device test runs in the app's own process and shares its Keystore, its
 * preferences, its files and its database with the person who uses the phone. A
 * test that resets, clears or deletes one of the app's own names takes away what
 * that person has, and a run that is killed half way never puts it back. So such
 * a test gives the state a name of its own, and this check refuses the ones that
 * do not. Reading the app's state stays allowed. The app's settings need no name of
 * their own: a run keeps them in files of its own, see [RunSettingsStoresTest].
 *
 * The check reads the sources, so it knows spellings and not meanings: it finds
 * the ways a test has done this before, listed in [Rule].
 */
class DeviceTestStateGuardTest {

    @get:JUnitRule
    val temporary = TemporaryFolder()

    /**
     * Everything the device tests are compiled from: their own sources under
     * [tests], and the ones they share with the unit tests under [shared],
     * which are named with their folder.
     */
    private fun sourcesOf(tests: File, shared: File): Map<String, String> =
        sourcesIn(tests) + sourcesIn(shared).mapKeys { (file, _) -> "$SHARED_NAME$file" }

    private fun sourcesIn(root: File): Map<String, String> =
        root.walkTopDown().filter { it.isFile && it.extension == "kt" }
            .associate { it.relativeTo(root).invariantSeparatorsPath.removePrefix(PACKAGE_PATH) to it.readText() }

    private fun folder(path: String): File = listOf(File(path), File("app/$path")).first { it.isDirectory }

    /**
     * The places that do this today, with the exact number in each file. There are
     * none left. A new place fails the check, and so does a number that is too high.
     */
    private val known = emptyMap<Pair<String, Rule>, Int>()

    @Test
    fun `device tests leave the state of the app alone`() {
        val sources = sourcesOf(folder(TEST_SOURCES), folder(SHARED_SOURCES))
        val (shared, own) = sources.keys.partition { it.startsWith(SHARED_NAME) }
        assertTrue("No device tests found under $TEST_SOURCES", own.isNotEmpty())
        assertTrue("No shared sources found under $SHARED_SOURCES", shared.isNotEmpty())

        val problems = problems(sources, known)

        assertTrue(problems.joinToString("\n", prefix = "\n"), problems.isEmpty())
    }

    @Test
    fun `a change of the app's state in a shared source is found`() {
        val tests = temporary.newFolder("androidTest")
        val shared = temporary.newFolder("sharedTest")
        File(tests, "${PACKAGE_PATH}ca/SomeTest.kt").apply { parentFile!!.mkdirs() }.writeText("fun a() = Unit\n")
        File(shared, "${PACKAGE_PATH}ca/Helper.kt").apply { parentFile!!.mkdirs() }
            .writeText("val ca = AndroidCA(context)\n\nfun clean() = ca.reset()\n")

        val problems = problems(sourcesOf(tests, shared), emptyMap())

        assertEquals(
            listOf("sharedTest/ca/Helper.kt:3: ${Rule.APP_AUTHORITY_RESET.what}. ${Rule.APP_AUTHORITY_RESET.instead}"),
            problems
        )
    }

    @Test
    fun `a new place is named with its file, its line and the way out`() {
        val source = "val ca = AndroidCA(context)\n\nfun tearDown() = ca.reset()\n"

        val problems = problems(mapOf("ca/SomeTest.kt" to source), emptyMap())

        assertEquals(
            listOf("ca/SomeTest.kt:3: ${Rule.APP_AUTHORITY_RESET.what}. ${Rule.APP_AUTHORITY_RESET.instead}"),
            problems
        )
    }

    @Test
    fun `the list of known places holds in both directions`() {
        val two = mapOf("ca/SomeTest.kt" to "val ca = AndroidCA(context)\nfun a() = ca.reset()\nfun b() = ca.reset()\n")
        val place = "ca/SomeTest.kt" to Rule.APP_AUTHORITY_RESET

        assertEquals(emptyList<String>(), problems(two, mapOf(place to 2)))
        assertEquals("one more than the list has", 2, problems(two, mapOf(place to 1)).size)
        assertEquals("one less than the list has", 1, problems(two, mapOf(place to 3)).size)
        assertEquals("a listed file that is gone", 1, problems(emptyMap(), mapOf(place to 1)).size)
    }

    @Test
    fun `a reset of the app's own authority or identity is refused`() {
        refuses(
            Rule.APP_AUTHORITY_RESET,
            "val ca = AndroidCA(context)\nfun a() { ca.reset() }",
            "val ca = AndroidCA(ApplicationProvider.getApplicationContext())\nfun a() { ca.reset() }",
            "val ca = AndroidCA(context, rootAlias = \"own_root\")\nfun a() { ca.reset() }",
            "fun a() { AppAuthority.of(context).reset() }",
            "val identity = DeviceIdentity(context)\nfun a() { identity.reset() }",
            "val dak = DeviceAttestationKey()\nfun a() { dak.reset() }",
            "val dak = DeviceAttestationKey(DeviceAttestationKey.ALIAS)\nfun a() { dak.reset() }",
        )
        allows(
            "val ca = AndroidCA(context)\nfun a() = assertFalse(ca.isInitialized())",
            "val ca = AndroidCA(context, rootAlias = a, intermediateAlias = b, prefsName = c, " +
                "sshAlias = d, sshRecordName = e)\nfun a() { ca.reset() }",
            "fun a() { AppAuthority.open = own::open\n AppAuthority.of(context).reset() }",
            "val identity = DeviceIdentity(context, prefix, name)\nfun a() { identity.reset() }",
            "val identity = DeviceIdentity(context, \"own_\", \"own\")\nfun a() { identity.reset() }",
            "val dak = DeviceAttestationKey(alias)\nfun a() { dak.reset() }",
            "val dak = DeviceAttestationKey(\"own\")\nfun a() { dak.reset() }",
            "fun a() { prompt.reset() }",
        )
    }

    @Test
    fun `the app's own policy is refused`() {
        refuses(
            Rule.APP_POLICY,
            "fun a() { EnterprisePolicyStoreHolder.get(context).apply(policy) }",
            "fun a() { File(context.filesDir, \"enterprise_policy.bin\").delete() }",
            "val file = File(context.filesDir, EnterprisePolicyStore.FILE_NAME)\nfun a() { file.delete() }",
            "fun a() { context.deleteFile(\"enterprise_policy.bin\") }",
            "fun a() { keyStore.deleteEntry(KeystoreAeadCipher.ENTERPRISE_POLICY_ALIAS) }",
        )
        allows(
            "fun a() { EnterprisePolicyStoreHolder.installForTest(own)\n EnterprisePolicyStoreHolder.get(context) }",
            "val own = RunPolicyStore(context)\nfun a() { EnterprisePolicyStoreHolder.get(context) }",
            "val file = File(directory, EnterprisePolicyStore.FILE_NAME)\nfun a() { directory.deleteRecursively() }",
        )
    }

    @Test
    fun `audit rows are not deleted by time`() {
        refuses(
            Rule.AUDIT_ROWS_BY_TIME,
            "fun a() { db.delete(\"audit_logs\", \"timestamp >= ?\", arrayOf(start)) }",
            "fun a() { db.execSQL(\"DELETE FROM audit_logs WHERE timestamp >= ?\", arrayOf(start)) }",
            "val db = XKeyDatabase.getInstance(context)\nfun a() { db.auditLogDao().deleteOlderThan(start) }",
            "val own = Room.inMemoryDatabaseBuilder(context, XKeyDatabase::class.java).build()\n" +
                "val dao = XKeyDatabase.getInstance(context).auditLogDao()\nfun a() { dao.deleteOlderThan(start) }",
            "fun a() { XKeyDatabase.getInstance(context).auditLogDao().deleteOlderThan(start) }",
        )
        allows(
            "fun a() { db.delete(\"audit_logs\", \"id = ?\", arrayOf(id)) }",
            "fun a() { db.delete(\"readings\", \"timestamp >= ?\", arrayOf(start)) }",
            "fun a() { db.execSQL(\"CREATE TABLE audit_logs (timestamp INTEGER NOT NULL)\") }",
            "val db = inMemory()\nfun a() { db.auditLogDao().deleteOlderThan(start) }",
            "val db = Room.inMemoryDatabaseBuilder(context, XKeyDatabase::class.java).build()\n" +
                "val dao = db.auditLogDao()\nval app = XKeyDatabase.getInstance(context)\n" +
                "fun a() { dao.deleteOlderThan(start) }",
        )
    }

    @Test
    fun `the app's own database is not emptied or replaced`() {
        refuses(
            Rule.APP_DATABASE_CLEARED,
            "fun a() { AuditLogger.clearAuditLog(context) }",
            "fun a() { XKeyDatabase.closeAndClear() }",
            "fun a() { XKeyDatabase.installForTest(own) }",
            "val db = XKeyDatabase.getInstance(context)\nfun a() { db.keyDao().deleteAll() }",
            "val db = XKeyDatabase.getInstance(context)\nfun a() { db.clearAllTables() }",
        )
        allows(
            "val db = inMemory()\nfun a() { db.keyDao().deleteAll() }",
            "val db = XKeyDatabase.getInstance(context)\nfun a() { db.keyDao().deleteByKeyId(own) }",
        )
    }

    @Test
    fun `the app's own settings are not cleared`() {
        refuses(
            Rule.APP_SETTINGS_CLEARED,
            "val settings = PinSettingsRepository(context)\nfun a() { settings.clearSettings() }",
            "fun a() { PinSettingsRepository(context).clearSettings() }",
            "val settings by lazy { PinSettingsRepository(context) }\nfun a() { settings.clearSettings() }",
            "fun a() { devices = EnrolledDeviceRepository(ApplicationProvider.getApplicationContext<Context>())\n" +
                " devices.clear() }",
        )
        allows(
            "val settings = PinSettingsRepository(context)\nfun a() = settings.getSettings()",
            "val settings = PinSettingsRepository(ownStore)\nfun a() { settings.clearSettings() }",
            "val settings = OwnRepository(context, \"own\")\nfun a() { settings.clearSettings() }",
            "val settings = PinSettingsRepository(context)\nval ids = mutableListOf(1)\nfun a() { ids.clear() }",
        )
    }

    @Test
    fun `keys are not deleted by a prefix of the app`() {
        refuses(
            Rule.APP_KEYS_BY_PREFIX,
            "fun a() { aliases.filter { it.startsWith(\"xkey_attest_\") }.forEach { store.deleteEntry(it) } }",
            "fun a() { aliases.filter { it.startsWith(PIV_KEYSTORE_ALIAS_PREFIX) }.forEach(store::deleteEntry) }",
            "val PREFIX = \"xkey_key_\"\nfun a() { for (x in all) if (x.startsWith(PREFIX)) store.deleteEntry(x) }",
            "fun a() { for (x in all) { if (!x.startsWith(\"xkey_key_\")) continue\n store.deleteEntry(x) } }",
            "fun mine() = aliases.filter { it.startsWith(\"xkey_key_ephemeral_\") }\n" +
                "fun a() { (mine() - before).forEach { store.deleteEntry(it) } }",
        )
        allows(
            "fun a() = aliases.count { it.startsWith(\"xkey_attest_\") }",
            "fun a() { aliases.filter { it.startsWith(\"xkey_attest_own_\") }.forEach { store.deleteEntry(it) } }",
            "fun a() { store.deleteEntry(own) }",
            "fun a() { reader = { x -> if (x.startsWith(\"xkey_credential_\")) { throw Unreadable() } }\n" +
                " store.deleteEntry(own) }",
        )
    }

    @Test
    fun `a PIV slot of the app is changed only through the claim`() {
        refuses(
            Rule.APP_PIV_SLOTS,
            "fun a() { XKeyDatabase.getInstance(context).pivSlotDao().upsert(row) }",
            "val db = XKeyDatabase.getInstance(context)\nfun a() { db.pivSlotDao().deleteBySlotId(\"9C\") }",
            "val dao = XKeyDatabase.getInstance(ApplicationProvider.getApplicationContext()).pivSlotDao()\n" +
                "fun a() { dao.upsert(row) }",
            "lateinit var dao: PivSlotDao\nfun setUp() { dao = XKeyDatabase.getInstance(context).pivSlotDao() }\n" +
                "fun tearDown() { slots.forEach { dao.deleteBySlotId(it.hexId) } }",
            "val dao by lazy { XKeyDatabase.getInstance(context).pivSlotDao() }\nfun a() { this.dao.insert(row) }",
            "val dao get() = XKeyDatabase.getInstance(context).pivSlotDao()\nfun a() { dao.update(row) }",
            "fun dao() = XKeyDatabase.getInstance(context)\n    .pivSlotDao()\nfun a() { dao().recordUsage(id) }",
            "val dao = XKeyDatabase.getInstance(context).pivSlotDao()\nfun a() { ids.forEach(dao::deleteBySlotId) }",
            "val own = Room.inMemoryDatabaseBuilder(context, XKeyDatabase::class.java).build()\n" +
                "val dao = XKeyDatabase.getInstance(context).pivSlotDao()\nfun a() { dao.upsert(row) }",
            "fun a() { seed(XKeyDatabase.getInstance(context).pivSlotDao()) }\n" +
                "fun seed(slots: PivSlotDao) { slots.upsert(row) }",
            "fun a() { PivKeyManager(XKeyDatabase.getInstance(context).pivSlotDao()).deleteKey(slot) }",
            "val db = XKeyDatabase.getInstance(context)\nval keys = PivKeyManager(db.pivSlotDao(), sdkInt = api(1))\n" +
                "fun a() { keys.deleteKey(slot) }",
            "lateinit var keys: PivKeyManager\nval dao = XKeyDatabase.getInstance(context).pivSlotDao()\n" +
                "fun a() { keys = PivKeyManager(\n  pivSlotDao = dao,\n )\n keys.generateKey(slot, algorithm) }",
        )
        refuses(
            Rule.APP_DATABASE_CLEARED,
            "fun a() { XKeyDatabase.getInstance(context).pivSlotDao().deleteAll() }",
        )
        allows(
            "val db = Room.inMemoryDatabaseBuilder(context, XKeyDatabase::class.java).build()\n" +
                "val dao = db.pivSlotDao()\nval app = XKeyDatabase.getInstance(context)\n" +
                "fun a() { dao.upsert(row)\n PivKeyManager(dao).deleteKey(slot) }",
            "val db = Room.inMemoryDatabaseBuilder(context, XKeyDatabase::class.java).build()\n" +
                "val app = XKeyDatabase.getInstance(context).pivSlotDao()\nfun a() { seed(db.pivSlotDao()) }\n" +
                "fun b() = app.getAll()\nval dao = db.pivSlotDao()\nfun seed(dao: PivSlotDao) { dao.upsert(row) }",
            "val dao = XKeyDatabase.getInstance(context).pivSlotDao()\nfun a() = dao.getBySlotId(\"9C\")",
            "val dao = XKeyDatabase.getInstance(context).pivSlotDao()\n" +
                "fun a() = PivKeyManager(dao).availableAlgorithms()",
            "val db = XKeyDatabase.getInstance(context)\nfun a() { db.keyDao().insert(own)\n keys.deleteKey(own) }",
            "val rows = RunPivRows(context, slot)\nval dao = XKeyDatabase.getInstance(context).pivSlotDao()\n" +
                "fun a() { rows.claim()\n rows.write(row)\n rows.manager(slot).generateKey(slot, algorithm)\n rows.remove() }",
            "val slot = RunPivSlot(PivSlot.RETIRED_1)\nfun a() { slot.remove(XKeyDatabase.getInstance(context).pivSlotDao()) }",
            "class RunPivRows(context: Context) {\n val dao = XKeyDatabase.getInstance(context).pivSlotDao()\n" +
                " fun write() { dao.upsert(row) }\n}",
        )
        assertEquals(
            "only the body of a helper may do it",
            listOf(5),
            findings(
                "class RunPivSlot {\n fun dao() = XKeyDatabase.getInstance(context).pivSlotDao()\n" +
                    " fun remove() { dao().deleteBySlotId(id) }\n}\nfun a() { dao().deleteBySlotId(id) }"
            ).map { it.line }
        )
    }

    @Test
    fun `comments and strings are not code`() {
        allows(
            "// AuditLogger.clearAuditLog(context)\nfun a() = Unit",
            "/** Not XKeyDatabase.closeAndClear() */\nfun a() = Unit",
            "val text = \"XKeyDatabase.closeAndClear()\"",
        )
    }

    private fun refuses(rule: Rule, vararg samples: String) {
        for (sample in samples) assertEquals(sample, listOf(rule), findings(sample).map { it.rule })
    }

    private fun allows(vararg samples: String) {
        for (sample in samples) assertEquals(sample, emptyList<Finding>(), findings(sample))
    }

    /** What a device test must not do to the state of the app, and what it does instead. */
    private enum class Rule(val what: String, val instead: String) {
        APP_AUTHORITY_RESET(
            "resets a certificate authority or device identity that has names of the app",
            "Open it with names of this run, as RunAuthority does; every name has to be given"
        ),
        APP_POLICY(
            "uses or deletes the policy the app keeps",
            "Install a store of this run with RunPolicyStore"
        ),
        AUDIT_ROWS_BY_TIME(
            "deletes audit rows by their time",
            "Delete them by a key id or a serial number this test made, or use a database of its own"
        ),
        APP_DATABASE_CLEARED(
            "empties or replaces the database of the app",
            "Use an in-memory database, or delete the rows this test made by their ids"
        ),
        APP_SETTINGS_CLEARED(
            "clears settings the app keeps",
            "Build the repository over a file of this run and delete that file"
        ),
        APP_KEYS_BY_PREFIX(
            "deletes keys by a prefix the app uses",
            "Delete the aliases this test made, by their full names"
        ),
        APP_PIV_SLOTS(
            "changes a PIV slot of the app, which may hold a person's key",
            "Claim the slot first and change it through RunPivRows or RunPivSlot"
        ),
    }

    /** One place in a source; [line] counts from 1. */
    private data class Finding(val line: Int, val rule: Rule)

    private fun problems(sources: Map<String, String>, known: Map<Pair<String, Rule>, Int>): List<String> {
        val found = sources.flatMap { (file, text) -> findings(text).map { (file to it.rule) to it.line } }
            .groupBy({ it.first }, { it.second })
        return (found.keys + known.keys).flatMap { place ->
            val (file, rule) = place
            val lines = found[place].orEmpty()
            val listed = known[place] ?: 0
            when {
                lines.size > listed -> lines.map { "$file:$it: ${rule.what}. ${rule.instead}" }
                lines.size < listed -> listOf(
                    "$file: ${rule.name} is listed $listed times and found ${lines.size} times. " +
                        "Shorten the list of known places in DeviceTestStateGuardTest"
                )
                else -> emptyList()
            }
        }
    }

    private fun findings(source: String): List<Finding> = Matcher(source).findings()

    /** Finds what [Rule] names in one source. */
    private class Matcher(private val source: String) {

        private val scanner = GateScopeScanner(source, emptyList())
        private val code = GateScopeScanner.codeOf(source)

        fun findings(): List<Finding> = listOf(
            Rule.APP_AUTHORITY_RESET to authorityResets(),
            Rule.APP_POLICY to policyUses(),
            Rule.AUDIT_ROWS_BY_TIME to auditDeletionsByTime(),
            Rule.APP_DATABASE_CLEARED to databaseClears(),
            Rule.APP_SETTINGS_CLEARED to settingsClears(),
            Rule.APP_KEYS_BY_PREFIX to prefixDeletions(),
            Rule.APP_PIV_SLOTS to pivSlotChanges(),
        ).flatMap { (rule, calls) -> calls.distinctBy { it.offset }.map { Finding(it.line + 1, rule) } }
            .sortedBy { it.line }

        private fun calls(pattern: String) = scanner.calls(Regex(pattern))

        private fun has(pattern: String) = calls(pattern).isNotEmpty()

        private fun authorityResets(): List<GateScopeScanner.Call> {
            val appAuthority = calls("""\bAndroidCA\s*\(""").any { call ->
                AUTHORITY_NAMES.any { name -> call.arguments.none { Regex("""^$name\s*=""").containsMatchIn(it) } }
            } || (has("""\bAppAuthority\s*\.\s*of\s*\(""") && !has("""\bAppAuthority\s*\.\s*open\s*=(?!=)"""))
            val appIdentity = calls("""\bDeviceIdentity\s*\(""").any { CONTEXT.matches(it.inBrackets()) }
            val appAttestation = calls("""\bDeviceAttestationKey\s*\(""")
                .any { it.inBrackets().isEmpty() || it.names(ATTESTATION_ALIAS) }
            return if (appAuthority || appIdentity || appAttestation) calls("""\.\s*reset\s*\(\s*\)""") else emptyList()
        }

        private fun policyUses(): List<GateScopeScanner.Call> {
            val ownStore = has("""\bEnterprisePolicyStoreHolder\s*\.\s*installForTest\s*\(""") ||
                has("""\bRunPolicyStore\s*\(""")
            val gets = if (ownStore) emptyList() else calls("""\bEnterprisePolicyStoreHolder\s*\.\s*get\s*\(""")
            val files = calls("""\b(?:File|resolve|getFileStreamPath)\s*\(""").filter { it.names(POLICY_FILE) }
                .flatMap { usesOf(it, "delete|deleteRecursively|deleteOnExit") }
            val direct = calls("""\b(?:deleteFile|deleteEntry)\s*\(""").filter { it.names(POLICY_FILE + POLICY_ALIAS) }
            return gets + files + direct
        }

        private fun auditDeletionsByTime(): List<GateScopeScanner.Call> {
            val rows = calls("""\.\s*delete\s*\(""").filter { it.names(listOf("audit_logs")) && it.names(listOf("timestamp")) }
            val statements = calls("""\b(?:execSQL|compileStatement)\s*\(""")
                .filter { AUDIT_DELETE_BY_TIME.containsMatchIn(it.inBrackets()) }
            return rows + statements + onAppDatabase("""\.\s*deleteOlderThan\w*\s*\(""")
        }

        private fun databaseClears(): List<GateScopeScanner.Call> {
            val always = calls("""\b(?:clearAuditLog|closeAndClear|XKeyDatabase\s*\.\s*installForTest)\s*\(""")
            return always + onAppDatabase("""\.\s*(?:deleteAll\w*|clearAllTables|deleteExceedingCount)\s*\(""")
        }

        /** In a source that opens the app's database: the calls not made on an in-memory one. */
        private fun onAppDatabase(pattern: String): List<GateScopeScanner.Call> {
            if (!has("""\bXKeyDatabase\s*\.\s*getInstance\s*\(""")) return emptyList()
            val own = inMemoryDatabases()
            return calls(pattern).filter { call ->
                CALLED_ON.find(code.substring(0, call.offset))?.groupValues?.get(1) !in own
            }
        }

        /** The names an in-memory database or something taken from it is kept under, and nothing else is. */
        private fun inMemoryDatabases(): Set<String> {
            val kept = KEPT_FROM.findAll(code).map { it.groupValues[1] to it.groupValues[2] }.toList()
            val names = mutableSetOf("Room.inMemoryDatabaseBuilder")
            while (names.addAll(kept.filter { (_, from) -> from in names || from.substringBefore('.') in names }.map { it.first })) {
                // Until no further name comes from one that is known.
            }
            return names - kept.filter { (_, from) -> from.startsWith("XKeyDatabase.") }.map { it.first }.toSet()
        }

        private fun settingsClears(): List<GateScopeScanner.Call> =
            calls("""\b\w+Repository\s*\(""")
                .filter { CONTEXT.matches(it.inBrackets()) }
                .flatMap { usesOf(it, "clearSettings|clear") }

        /**
         * A filter on one of the app's prefixes in a function that deletes keys,
         * and a call of a function with such a filter right where keys are deleted.
         */
        private fun prefixDeletions(): List<GateScopeScanner.Call> {
            val deletions = calls("""\bdelete(?:Entry|Key\w*)\b""")
            val prefixes = APP_PREFIXES.map { "\"$it\"" } + PREFIX_CONSTANTS + ownNamesOfAppPrefixes()
            return calls("""\.\s*startsWith\s*\(""").filter { it.inBrackets() in prefixes && !it.onlyThrows() }.flatMap { filter ->
                val function = scanner.enclosingFunction(filter.offset) ?: return@flatMap emptyList()
                if (deletions.any { it.offset in function.body }) return@flatMap listOf(filter)
                calls("""\b${function.name}\s*\(""")
                    .filter { it.offset !in function.offset..function.body.last }
                    .filter { use -> deletions.any { it.line in use.line..use.line + 2 } }
            }
        }

        /**
         * Changes of PIV rows in the app's database, and of the keys a manager over it
         * has. The bodies of the two helpers that claim a slot first may do it.
         */
        private fun pivSlotChanges(): List<GateScopeScanner.Call> {
            val dao = appPivDao()
            val manager = keptOr("""\bPivKeyManager\s*\(\s*(?:\w+\s*=\s*)?$dao\s*(?:,$IN_BRACKETS)?\)""", "PivKeyManager")
            val helpers = PIV_HELPER.findAll(code).map { it.range.first..closing(it.range.last) }.toList()
            return (calls("""$dao$MEMBER(?:$PIV_ROW_CHANGES)\b""") + calls("""$manager$MEMBER(?:$PIV_KEY_CHANGES)\b"""))
                .filter { call -> helpers.none { call.offset in it } }
        }

        /** A pattern for the PIV rows of the app's database, as this source writes them. */
        private fun appPivDao(): String {
            val database = keptOr("""\bXKeyDatabase\s*\.\s*getInstance\s*\($IN_BRACKETS\)""")
            return keptOr("""$database\s*\.\s*pivSlotDao\s*\(\s*\)""", "PivSlotDao")
        }

        /**
         * [expression], or a name it is kept under. Where the source has the expression,
         * a name that is only declared with [type], such as a parameter, counts too.
         */
        private fun keptOr(expression: String, type: String? = null): String {
            val names = Regex("""$NAME_BEFORE(?:$expression)(?!\s*[?!]*\s*\.)""").findAll(code)
                .map { it.groupValues[1] }.toMutableSet()
            if (type != null && Regex(expression).containsMatchIn(code)) {
                names += Regex("""\b(\w+)\s*:\s*$type\b(?!\s*\??\s*[.=])""").findAll(code).map { it.groupValues[1] }
                    .filterNot { Regex("""\b$it\b(?:\s*:\s*$type\??)?\s*(?:=(?!=)|by\b)""").containsMatchIn(code) }
            }
            return (listOf(expression) + names.map { """\b$it\b(?:\s*\(\s*\))?""" }).joinToString("|", "(?:", ")")
        }

        /** The offset of the `}` that closes the `{` at [open]. */
        private fun closing(open: Int): Int {
            var depth = 0
            for (i in open until code.length) {
                if (code[i] == '{') depth++
                if (code[i] == '}' && --depth == 0) return i
            }
            return code.length - 1
        }

        /** Whether the call is the condition of an `if` that throws, which chooses no key to delete. */
        private fun GateScopeScanner.Call.onlyThrows() = THROWS_NEXT.containsMatchIn(code.substring(offset))

        private fun ownNamesOfAppPrefixes(): List<String> =
            Regex("""\bval\s+(\w+)(?:\s*:\s*String)?\s*=\s*"([^"]*)"""").findAll(source)
                .filter { it.groupValues[2] in APP_PREFIXES }
                .map { it.groupValues[1] }.toList()

        private fun GateScopeScanner.Call.names(words: List<String>) = inBrackets().let { text -> words.any { it in text } }

        /** What stands between the brackets of the call; `arguments` leaves out a last one that is only a string. */
        private fun GateScopeScanner.Call.inBrackets(): String {
            val open = code.indexOf('(', offset)
            var depth = 0
            for (i in open until code.length) {
                if (code[i] == '(') depth++
                if (code[i] == ')' && --depth == 0) return source.substring(open + 1, i).trim()
            }
            return source.substring(open + 1)
        }

        /** The calls of [methods] on what [made] returns: on the name it is kept under, or on the spot. */
        private fun usesOf(made: GateScopeScanner.Call, methods: String): List<GateScopeScanner.Call> {
            val name = KEPT_UNDER.find(source.substring(0, made.offset))?.groupValues?.get(1)
            return if (name != null) {
                calls("""\b$name\s*\??\.\s*(?:$methods)\s*\(""")
            } else {
                calls("""\.\s*(?:$methods)\s*\(""").filter { it.line == made.line && it.offset > made.offset }
            }
        }
    }

    private companion object {
        const val TEST_SOURCES = "src/androidTest/kotlin"
        const val SHARED_SOURCES = "src/sharedTest/kotlin"
        const val PACKAGE_PATH = "com/automatethethings/xkey/"

        /** What the name of a shared source starts with. */
        const val SHARED_NAME = "sharedTest/"

        /** Every name an authority is kept under; one that is left out is the app's. */
        val AUTHORITY_NAMES = listOf("rootAlias", "intermediateAlias", "prefsName", "sshAlias", "sshRecordName")

        val ATTESTATION_ALIAS = listOf("DeviceAttestationKey.ALIAS", "\"xkey_device_attestation_key\"")
        val POLICY_FILE = listOf("enterprise_policy.bin", "EnterprisePolicyStore.FILE_NAME")
        val POLICY_ALIAS = listOf("xkey_enterprise_policy_key", "ENTERPRISE_POLICY_ALIAS")

        val APP_PREFIXES = listOf(
            "xkey_",
            "xkey_credential_",
            "xkey_key_",
            "xkey_key_ephemeral_",
            "xkey_attest_",
            "xkey_piv_",
            "xkey_device_identity_",
            "xkey_enterprise_policy_key",
            "xkey_enterprise_policy_key.",
            "xkey_pqc_probe_",
            "xkey_pqc_wrap_",
        )
        val PREFIX_CONSTANTS = listOf(
            "KeystoreManager.KEY_ALIAS_PREFIX",
            "KeystoreManager.KEY_ALIAS_PREFIX_GENERAL",
            "PIV_KEYSTORE_ALIAS_PREFIX",
            "DeviceIdentity.ALIAS_PREFIX",
            "KeystoreAeadCipher.PQC_PROBE_ALIAS_PREFIX",
            "KeystoreAeadCipher.PQC_WRAP_ALIAS_PREFIX",
            "KeystoreAeadCipher.ENTERPRISE_POLICY_ALIAS",
            "KeystoreAeadCipher.ENTERPRISE_POLICY_ALIAS_PREFIX",
        )

        /** An argument that is a context and nothing else. */
        val CONTEXT = Regex(
            """(?:\w+\s*=\s*)?(?:\w*[cC]ontext|ctx|[\w.()]+\.\w*[cC]ontext|""" +
                """ApplicationProvider\.getApplicationContext(?:<\w+>)?\(\))"""
        )

        val AUDIT_DELETE_BY_TIME = Regex(
            """DELETE\s+FROM\s+audit_logs\b.*\btimestamp\b""",
            setOf(RegexOption.IGNORE_CASE, RegexOption.DOT_MATCHES_ALL)
        )

        /** A `startsWith` that ends the condition of an `if` with a `throw` as its first statement. */
        val THROWS_NEXT = Regex("""^\.\s*startsWith\s*\([^()]*\)\s*\)\s*\{?\s*throw\b""")

        /** What may stand between the brackets of a call, with up to two more pairs in it. */
        const val IN_BRACKETS = """[^()]*(?:\([^()]*(?:\([^()]*\)[^()]*)*\)[^()]*)*"""

        /** What stands between an object and the name of what is called on it. */
        const val MEMBER = """\s*[?!]*\s*(?:\.|::)\s*"""

        /** A name and what joins it to what it stands for: a value, a `lazy` one, a getter or a short function. */
        const val NAME_BEFORE =
            """(\w+)(?:\s*\(\s*\))?(?:\s*:\s*[\w<>?.]+)?\s*(?:(?:get\s*\(\s*\)\s*)?=|\bby\s+lazy\s*\{)\s*"""

        const val PIV_ROW_CHANGES = "upsert|insert|update|deleteBySlotId|recordUsage"
        const val PIV_KEY_CHANGES = "deleteKey|generateKey|importCertificate"

        /** The start of a class that claims a PIV slot before it changes it. */
        val PIV_HELPER = Regex("""\bclass\s+(?:RunPivSlot|RunPivRows)\b[^{]*\{""")

        /** A name and the first two words of what is kept under it. */
        val KEPT_FROM = Regex("""(\w+)(?:\s*:\s*[\w<>?.]+)?\s*=\s*(\w+\.\w+)""")

        /** The first word of the chain a call is made on, at the end of the text before the call. */
        val CALLED_ON = Regex("""(\w+)(?:\([^()]*\))?(?:\s*\??\.\s*\w+(?:\([^()]*\))?)*\s*\??$""")

        /** The name before an assignment, at the end of the text before a call. */
        val KEPT_UNDER = Regex("""(\w+)(?:\s*:\s*[\w<>?.]+)?\s*(?:=|\bby\s+lazy\s*\{)\s*$""")
    }
}
