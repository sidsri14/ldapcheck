const filter = "(objectClass=person)";
const res = await conn.search(base, filter);
