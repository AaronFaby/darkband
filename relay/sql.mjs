export function first(sql, query, ...bindings) {
  return sql.exec(query, ...bindings).toArray()[0];
}

export function deliveryUsage(sql, recipients) {
  // Keep ciphertext out of the GROUP BY sorter even when a wire has many recipients.
  return sql.exec(
    `WITH sizes AS MATERIALIZED (SELECT seq,octet_length(wire) AS bytes FROM messages)
      SELECT recipient,COUNT(*) AS messages,COALESCE(SUM(sizes.bytes),0) AS bytes
      FROM deliveries JOIN sizes USING (seq)
      WHERE recipient IN (SELECT value FROM json_each(?)) GROUP BY recipient`,
    JSON.stringify(recipients),
  ).toArray();
}
