// SPDX-License-Identifier: Apache-2.0
import {DatabaseSync} from 'node:sqlite'
import {readFileSync} from 'node:fs'
export function database(){
 const sql=new DatabaseSync(':memory:')
 sql.exec(readFileSync(new URL('./tables.sql',import.meta.url),'utf8'))
 const DB={prepare(s){
  const stmt=sql.prepare(s)
  let args=[]
  return {bind(...a){args=a;return this},all(){return {results:stmt.all(...args)}},run(){return {meta:stmt.run(...args)}}}
 },batch(stmts){
  sql.exec('BEGIN');try{const results=stmts.map(s=>s.all());sql.exec('COMMIT');return results}catch(e){sql.exec('ROLLBACK');throw e}
 }}
 return {DB,sql}
}
