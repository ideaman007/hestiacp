<!-- Begin toolbar -->
<div class="toolbar">
	<div class="toolbar-inner">
		<div class="toolbar-buttons">
			<?php if ($_SESSION["userContext"] === "admin" && isset($_GET["user"]) && $_GET["user"] !== $_SESSION['ROOT_USER']) { ?>
				<a class="button button-secondary button-back js-button-back" href="/list/key/?<?= tohtml(http_build_query(["user" => $_GET["user"]])) ?>">
					<i class="fas fa-arrow-left icon-blue"></i><?= tohtml( _("Back")) ?>
				</a>
			<?php } else { ?>
				<a class="button button-secondary button-back js-button-back" href="/list/key/">
					<i class="fas fa-arrow-left icon-blue"></i><?= tohtml( _("Back")) ?>
				</a>
			<?php } ?>
		</div>
		<div class="toolbar-buttons">
			<button type="submit" class="button" form="main-form">
				<i class="fas fa-floppy-disk icon-purple"></i><?= tohtml( _("Save")) ?>
			</button>
		</div>
	</div>
</div>
<!-- End toolbar -->

<div class="container">

	<form id="main-form" name="v_add_key" method="post">
		<input type="hidden" name="token" value="<?= tohtml($_SESSION["token"]) ?>">
		<input type="hidden" name="ok" value="Add">

		<div class="form-container">
			<h1 class="u-mb20"><?= tohtml( _("Add SSH Key")) ?></h1>
			<?php show_alert_message($_SESSION); ?>
			<div>
				<label for="v_key" class="form-label"><?= tohtml( _("SSH Key")) ?></label>
				<textarea class="form-control u-min-height300" name="v_key" id="v_key" required><?= tohtml(trim($v_key, "'")) ?></textarea>
			</div>
			<h2 class="u-mt20 u-mb10"><?= tohtml( _("Restrictions")) ?></h2>
			<p class="hint u-mb10"><?= tohtml( _("Optional limits saved in front of the key in authorized_keys. Leave them empty for a normal key.")) ?></p>
			<div class="u-mb10">
				<label for="v_from" class="form-label">
					<?= tohtml( _("Allow from")) ?> <span class="optional">(<?= tohtml( _("Optional")) ?>)</span>
				</label>
				<input type="text" class="form-control" name="v_from" id="v_from" value="<?= tohtml($v_from) ?>" placeholder="203.0.113.10, 198.51.100.0/24">
				<p class="hint"><?= tohtml( _("Only allow this key from these IP addresses, CIDR ranges or host names, separated by commas. Examples: 203.0.113.10 (one IP), 198.51.100.0/24 (a whole network), 2001:db8::/32 (IPv6), *.example.com (host name pattern, only works when sshd has UseDNS yes), 198.51.100.0/24, !198.51.100.7 (the whole network except one IP; a ! entry on its own blocks everything). Leave empty to allow from anywhere.")) ?></p>
			</div>
			<div class="form-check u-mb10">
				<input class="form-check-input" type="checkbox" name="v_restrict" id="v_restrict" value="yes" <?php if ($v_restrict === "yes") { echo ' checked'; } ?>>
				<label for="v_restrict"><?= tohtml( _("Restrict this key")) ?> <span class="optional">(<?= tohtml( _("Optional")) ?>)</span></label>
				<p class="hint"><?= tohtml( _("Blocks port, agent and X11 forwarding, terminal (pty) allocation and ~/.ssh/rc. Example: a backup or deploy key that only runs rsync, scp or SFTP. Do not tick it for a key you use for an interactive shell login.")) ?></p>
			</div>
			<div class="u-mb10">
				<label for="v_expiry" class="form-label">
					<?= tohtml( _("Expiry date")) ?> <span class="optional">(<?= tohtml( _("Optional")) ?>)</span>
				</label>
				<input type="date" class="form-control" name="v_expiry" id="v_expiry" value="<?= tohtml($v_expiry) ?>">
				<p class="hint"><?= tohtml( _("The key stops working at 00:00 server time on this date. Example: to allow a contractor up to and including 31 December, pick 1 January. Leave empty for a key that never expires.")) ?></p>
			</div>
		</div>

	</form>

</div>
