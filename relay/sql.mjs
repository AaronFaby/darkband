export function first(sql, query, ...bindings) {
  return sql.exec(query, ...bindings).toArray()[0];
}
