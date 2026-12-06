<script type="text/javascript">
    $(function(){
        var fieldsToHideOnSingleMode = "#mail_recipients_with_roles_group, #mail_into_to_group, #mail_number_recipients_group";
        if($("#mail_sending_mode").val() == 1) {
            $(fieldsToHideOnSingleMode).hide();
        }
        $("#mail_sending_mode").on("change", function() {
            if($("#mail_sending_mode").val() == 1) {
                $(fieldsToHideOnSingleMode).slideUp("slow");
            } else {
                $(fieldsToHideOnSingleMode).slideDown("slow");
            }
        });
        if($("input[name='mail_send_method']:checked").val() !== "SMTP") {
            $("#smtp_settings").hide();
        }
        $("input[name='mail_send_method']").on("change", function() {
            if($(this).val() === "SMTP") {
                $("#smtp_settings").slideDown("slow");
            } else {
                $("#smtp_settings").slideUp("slow");
            }
        });
        $("#mail_smtp_secure").on("change", function() {
            var smtpPorts = {
                "": 25,
                "ssl": 465,
                "tls": 587
            };
            $("#mail_smtp_port").val(smtpPorts[$(this).val()]);
        });

        function updateSmtpAuthSettings() {
            if ($("input[name='mail_smtp_auth_method']:checked").val() === "oauth2") {
                $("#smtp_password_settings").hide();
                $("#smtp_oauth2_settings").show();
            } else {
                $("#smtp_password_settings").show();
                $("#smtp_oauth2_settings").hide();
            }
        }

        function updateSmtpOAuthSettings() {
            var provider = $("#mail_smtp_oauth2_provider").val();
            var grantType = $("#mail_smtp_oauth2_grant_type").val();
            var $grantType = $("#mail_smtp_oauth2_grant_type");

            $grantType.find("option[value='client_credentials']").prop("disabled", provider === "google");
            if (provider === "google" && grantType === "client_credentials") {
                $grantType.val("authorization_code");
                updateSmtpOAuthSettings();
                return;
            }

            $("#mail_smtp_oauth2_tenant_group").toggle(provider === "microsoft");
            $("#smtp_oauth2_generic_settings").toggle(provider === "generic");
            $("#mail_smtp_oauth2_authorization_endpoint_group").toggle(
                provider === "generic" && grantType === "authorization_code"
            );
            $("#smtp_oauth2_redirect_settings, #smtp_oauth2_connect_settings").toggle(grantType === "authorization_code");
        }

        updateSmtpAuthSettings();
        updateSmtpOAuthSettings();
        $("input[name='mail_smtp_auth_method']").on("change", updateSmtpAuthSettings);
        $("#mail_smtp_oauth2_provider, #mail_smtp_oauth2_grant_type").on("change", updateSmtpOAuthSettings);
    });
</script>

<form {foreach $attributes as $attribute}
        {$attribute@key}="{$attribute}"
    {/foreach}>

    {include 'sys-template-parts/form.input.tpl' data=$elements['adm_csrf_token']}
    {include 'sys-template-parts/form.radio.tpl' data=$elements['mail_send_method']}
    {include 'sys-template-parts/form.select.tpl' data=$elements['mail_sender_mode']}
    {include 'sys-template-parts/form.input.tpl' data=$elements['mail_sender_email']}
    {include 'sys-template-parts/form.input.tpl' data=$elements['mail_sender_name']}
    {include 'sys-template-parts/form.checkbox.tpl' data=$elements['mail_send_to_all_addresses']}
    {include 'sys-template-parts/form.select.tpl' data=$elements['mail_sending_mode']}
    {include 'sys-template-parts/form.select.tpl' data=$elements['mail_recipients_with_roles']}
    {include 'sys-template-parts/form.checkbox.tpl' data=$elements['mail_into_to']}
    {include 'sys-template-parts/form.input.tpl' data=$elements['mail_number_recipients']}
    <div id="smtp_settings">
        {include 'sys-template-parts/form.input.tpl' data=$elements['mail_smtp_host']}
        {include 'sys-template-parts/form.input.tpl' data=$elements['mail_smtp_port']}
        {include 'sys-template-parts/form.select.tpl' data=$elements['mail_smtp_secure']}
        {include 'sys-template-parts/form.input.tpl' data=$elements['mail_smtp_user']}
        {include 'sys-template-parts/form.radio.tpl' data=$elements['mail_smtp_auth_method']}
        <div id="smtp_password_settings">
            {include 'sys-template-parts/form.checkbox.tpl' data=$elements['mail_smtp_auth']}
            {include 'sys-template-parts/form.select.tpl' data=$elements['mail_smtp_authentication_type']}
            {include 'sys-template-parts/form.input.tpl' data=$elements['mail_smtp_password']}
        </div>
        <div id="smtp_oauth2_settings">
            {include 'sys-template-parts/form.select.tpl' data=$elements['mail_smtp_oauth2_provider']}
            {include 'sys-template-parts/form.select.tpl' data=$elements['mail_smtp_oauth2_grant_type']}
            {include 'sys-template-parts/form.input.tpl' data=$elements['mail_smtp_oauth2_tenant']}
            {include 'sys-template-parts/form.input.tpl' data=$elements['mail_smtp_oauth2_client_id']}
            {include 'sys-template-parts/form.input.tpl' data=$elements['mail_smtp_oauth2_client_secret']}
            {if isset($elements['mail_smtp_oauth2_client_secret_remove'])}
                {include 'sys-template-parts/form.checkbox.tpl' data=$elements['mail_smtp_oauth2_client_secret_remove']}
            {/if}
            <div id="smtp_oauth2_generic_settings">
                {include 'sys-template-parts/form.input.tpl' data=$elements['mail_smtp_oauth2_token_endpoint']}
                {include 'sys-template-parts/form.input.tpl' data=$elements['mail_smtp_oauth2_authorization_endpoint']}
                {include 'sys-template-parts/form.input.tpl' data=$elements['mail_smtp_oauth2_scope']}
                {include 'sys-template-parts/form.checkbox.tpl' data=$elements['mail_smtp_oauth2_allow_private_network']}
            </div>
            <div id="smtp_oauth2_redirect_settings">
                {include 'sys-template-parts/form.custom-content.tpl' data=$elements['mail_smtp_oauth2_redirect_uri']}
            </div>
            <div id="smtp_oauth2_connect_settings">
                {include 'sys-template-parts/form.custom-content.tpl' data=$elements['mail_smtp_oauth2_connect']}
            </div>
            {include 'sys-template-parts/form.custom-content.tpl' data=$elements['mail_smtp_oauth2_token_test']}
        </div>
    </div>
    {include 'sys-template-parts/form.custom-content.tpl' data=$elements['send_test_email']}
    {include 'sys-template-parts/form.button.tpl' data=$elements['adm_button_save_email_dispatch']}
    <div class="form-alert" style="display: none;">&nbsp;</div>
</form>
