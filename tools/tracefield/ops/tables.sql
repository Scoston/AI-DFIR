CREATE TABLE `tf_history` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`source` text NOT NULL,
	`stamp` integer NOT NULL,
	`total` integer NOT NULL,
	`message` text NOT NULL,
	`alert` integer NOT NULL
);
--> statement-breakpoint
CREATE INDEX `tf_time` ON `tf_history` (`stamp`);--> statement-breakpoint
CREATE INDEX `tf_alert` ON `tf_history` (`alert`,`stamp`);--> statement-breakpoint
CREATE TABLE `tf_status` (
	`id` text PRIMARY KEY NOT NULL,
	`attempt` integer NOT NULL,
	`ok` integer NOT NULL,
	`due` integer NOT NULL,
	`fails` integer NOT NULL,
	`reason` text NOT NULL,
	`total` integer NOT NULL,
	`sample` text NOT NULL,
	`signal` text NOT NULL
);
--> statement-breakpoint
CREATE TABLE `tf_pulse` (
	`id` text PRIMARY KEY NOT NULL,
	`started` integer NOT NULL,
	`finished` integer NOT NULL
);
