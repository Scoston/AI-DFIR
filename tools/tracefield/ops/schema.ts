import {sqliteTable,integer,text,index} from 'drizzle-orm/sqlite-core'
export const monitor=sqliteTable('tf_status',{
 id:text('id').primaryKey(),attempt:integer('attempt').notNull(),ok:integer('ok').notNull(),
 due:integer('due').notNull(),fails:integer('fails').notNull(),reason:text('reason').notNull(),
 total:integer('total').notNull(),sample:text('sample').notNull(),signal:text('signal').notNull()
})
export const history=sqliteTable('tf_history',{
 id:integer('id').primaryKey({autoIncrement:true}),source:text('source').notNull(),stamp:integer('stamp').notNull(),total:integer('total').notNull(),message:text('message').notNull(),alert:integer('alert').notNull()
},t=>[index('tf_time').on(t.stamp),index('tf_alert').on(t.alert,t.stamp)])
export const pulse=sqliteTable('tf_pulse',{
 id:text('id').primaryKey(),started:integer('started').notNull(),finished:integer('finished').notNull()
})
