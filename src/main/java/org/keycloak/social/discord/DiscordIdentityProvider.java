/*
 * Copyright 2018 Red Hat, Inc. and/or its affiliates
 * and other contributors as indicated by the @author tags.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.keycloak.social.discord;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;
import jakarta.ws.rs.core.Response;
import org.jboss.logging.Logger;
import org.keycloak.broker.oidc.AbstractOAuth2IdentityProvider;
import org.keycloak.broker.oidc.mappers.AbstractJsonUserAttributeMapper;
import org.keycloak.broker.provider.BrokeredIdentityContext;
import org.keycloak.broker.provider.IdentityBrokerException;
import org.keycloak.broker.provider.UserAuthenticationIdentityProvider;
import org.keycloak.broker.provider.util.SimpleHttp;
import org.keycloak.broker.social.SocialIdentityProvider;
import org.keycloak.events.EventBuilder;
import org.keycloak.models.KeycloakSession;
import org.keycloak.services.ErrorPageException;
import org.keycloak.services.messages.Messages;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

public class DiscordIdentityProvider
        extends AbstractOAuth2IdentityProvider<DiscordIdentityProviderConfig>
        implements SocialIdentityProvider<DiscordIdentityProviderConfig>,
                   UserAuthenticationIdentityProvider<DiscordIdentityProviderConfig> {

    private static final Logger log = Logger.getLogger(DiscordIdentityProvider.class);
    public static final String AUTH_URL = "https://discord.com/oauth2/authorize";
    public static final String TOKEN_URL = "https://discord.com/api/oauth2/token";
    public static final String PROFILE_URL = "https://discord.com/api/users/@me";
    public static final String GROUP_URL = "https://discord.com/api/users/@me/guilds";
    public static final String GUILD_MEMBER_URL = "https://discord.com/api/users/@me/guilds/%s/member";
    private static final int GUILDS_PAGE_SIZE = 200;
    private static final double MAX_RETRY_AFTER_SECONDS = 5;
    /**
     * The brokered context data key of the user guild list, as a JSON array of objects with "id", "name" and "icon".
     * Only set if the provider has a bot token.
     */
    public static final String USER_GUILDS = "discord.user.guilds";
    public static final String DEFAULT_SCOPE = "identify email";
    public static final String GUILDS_SCOPE = "guilds";
    public static final String ROLES_SCOPE = "guilds.members.read";
    public static final String USER_PICTURE_URL = "https://cdn.discordapp.com/avatars/%s/%s.%s?size=256";
    public static final String GUILD_ICON_URL = "https://cdn.discordapp.com/icons/%s/%s.%s?size=128";
    private static final Pattern IMAGE_HASH_PATTERN = Pattern.compile("^(a_)?[0-9a-f]{32}$");
    private static final Pattern DISCORD_ID_PATTERN = Pattern.compile("^\\d+$");

    public DiscordIdentityProvider(KeycloakSession session, DiscordIdentityProviderConfig config) {
        super(session, config);
        config.setAuthorizationUrl(AUTH_URL);
        config.setTokenUrl(TOKEN_URL);
        config.setUserInfoUrl(PROFILE_URL);
        if (config.isPromptNone()) {
            config.getConfig().put("prompt", "none");
        }
    }

    protected boolean supportsExternalExchange() {
        return true;
    }

    protected String getProfileEndpointForValidation(EventBuilder event) {
        return PROFILE_URL;
    }

    protected BrokeredIdentityContext extractIdentityFromProfile(EventBuilder event, JsonNode profile) {
        log.info("extractIdentityFromProfile called");

        BrokeredIdentityContext user = new BrokeredIdentityContext(getJsonProperty(profile, "id"), getConfig());

        String username = getJsonProperty(profile, "username");
        String discriminator = getJsonProperty(profile, "discriminator");
        if (!"0".equals(discriminator)) {
            username += "#" + discriminator;
        }

        user.setUsername(username);

        JsonNode emailNode = profile.get("email");
        JsonNode verifiedNode = profile.get("verified");

        if (emailNode != null && !emailNode.isNull()) {
            if (verifiedNode == null || !verifiedNode.asBoolean()) {
                throw new IdentityBrokerException("Discord account email is not verified");
            }
            user.setEmail(emailNode.asText());
        }

        setUserPicture(user, profile);
        user.setIdp(this);

        AbstractJsonUserAttributeMapper.storeUserProfileForMapper(user, profile, getConfig().getAlias());

        log.info("User created: username=" + user.getUsername() + ", email=" + user.getEmail());

        return user;
    }

    private void setUserPicture(BrokeredIdentityContext user, JsonNode profile) {
        String pictureUrl = cdnImageUrl(USER_PICTURE_URL, user.getId(), getJsonProperty(profile, "avatar"));
        if (pictureUrl == null) {
            return;
        }

        user.setUserAttribute("picture", pictureUrl);

        if (profile instanceof ObjectNode objectNode) {
            objectNode.put("picture", pictureUrl);
        }

        log.info("User picture set: " + pictureUrl);
    }

    /**
     * Returns the Discord CDN URL of an image, or null if the ID or image hash is not valid.
     *
     * @param urlFormat {@link #USER_PICTURE_URL} or {@link #GUILD_ICON_URL}
     */
    public static String cdnImageUrl(String urlFormat, String id, String hash) {
        if (id == null || !DISCORD_ID_PATTERN.matcher(id).matches()
                || hash == null || !IMAGE_HASH_PATTERN.matcher(hash).matches()) {
            return null;
        }
        String extension = hash.startsWith("a_") ? "gif" : "png";
        return String.format(urlFormat, id, hash, extension);
    }

    protected BrokeredIdentityContext doGetFederatedIdentity(String accessToken) {
        log.info("doGetFederatedIdentity started");

        JsonNode profile;

        try {
            profile = SimpleHttp.doGet(PROFILE_URL, session)
                    .header("Authorization", "Bearer " + accessToken)
                    .asJson();
        } catch (Exception e) {
            throw new IdentityBrokerException("Could not obtain user profile from Discord.", e);
        }

        ArrayNode groups = JsonNodeFactory.instance.arrayNode();

        // Fetch the user guild list only one time: the route has a small rate limit bucket.
        List<JsonNode> userGuilds = getConfig().hasAllowedGuilds() || getConfig().hasBotToken()
                ? fetchGuilds(session, "Bearer " + accessToken)
                : null;
        Set<String> userGuildIds = userGuilds == null ? null : userGuilds.stream()
                .map(guild -> getJsonProperty(guild, "id"))
                .collect(Collectors.toSet());

        if (getConfig().hasAllowedGuilds()) {
            if (getConfig().getAllowedGuildsAsSet().stream().noneMatch(userGuildIds::contains)) {
                throw new ErrorPageException(session, Response.Status.FORBIDDEN, Messages.INVALID_REQUESTER);
            }
        }

        if (getConfig().hasDiscordRoleMapping()) {
            Map<String, Map<String, String>> mappedRoles = getConfig().getDiscordRoleMappingAsMap();
            log.info("Discord role mapping: " + mappedRoles);

            if (mappedRoles.size() > 5) {
                log.warnf("Role mapping contains %d guilds — this causes %d sequential HTTP requests to Discord API. " +
                        "Consider Discord rate limits (50 req/s per token).", mappedRoles.size(), mappedRoles.size());
            }

            for (String guildId : mappedRoles.keySet()) {
                if (userGuildIds != null && !userGuildIds.contains(guildId)) {
                    continue;
                }
                Map<String, String> guildMap = mappedRoles.get(guildId);

                try {
                    JsonNode guildMember = getJson(SimpleHttp.doGet(String.format(GUILD_MEMBER_URL, guildId), session)
                            .header("Authorization", "Bearer " + accessToken));

                    log.info("Guild member response: " + guildMember.toPrettyString());

                    if (!guildMember.has("joined_at")) {
                        continue;
                    }

                    JsonNode rolesNode = guildMember.get("roles");

                    if (rolesNode != null && rolesNode.isArray()) {
                        for (JsonNode role : rolesNode) {
                            String roleId = role.asText();
                            log.info("Found roleId: " + roleId);

                            if (guildMap.containsKey(roleId)) {
                                String group = guildMap.get(roleId);
                                log.info("Mapped role " + roleId + " to group " + group);
                                groups.add(group + ":" + roleId);
                            }
                        }
                    }
                } catch (Exception e) {
                    log.error("Failed to process guild " + guildId, e);
                }
            }
        }

        if (profile instanceof ObjectNode objectNode) {
            objectNode.set("discord-groups", groups);
            log.info("Final discord-groups: " + groups.toPrettyString());
        }

        BrokeredIdentityContext user = extractIdentityFromProfile(null, profile);

        if (getConfig().hasBotToken()) {
            // The guild picker reads the list from the brokered context, so that it does not fetch it again.
            ArrayNode storedGuilds = JsonNodeFactory.instance.arrayNode();
            userGuilds.forEach(guild -> storedGuilds.add(((ObjectNode) guild).retain("id", "name", "icon")));
            user.getContextData().put(USER_GUILDS, storedGuilds.toString());
        }

        return user;
    }

    /**
     * Returns all guilds of the token owner from {@link #GROUP_URL}, following pagination.
     *
     * @param authorization the full Authorization header value, e.g. "Bearer &lt;token&gt;" or "Bot &lt;token&gt;"
     */
    public static List<JsonNode> fetchGuilds(KeycloakSession session, String authorization) {
        List<JsonNode> guilds = new ArrayList<>();
        String after = "0";
        try {
            while (true) {
                JsonNode page = getJson(SimpleHttp.doGet(GROUP_URL, session)
                        .header("Authorization", authorization)
                        .param("limit", String.valueOf(GUILDS_PAGE_SIZE))
                        .param("after", after));
                if (page == null || !page.isArray()) {
                    throw new IdentityBrokerException("Unexpected guild list response from Discord: " + page);
                }
                page.forEach(guilds::add);
                if (page.size() < GUILDS_PAGE_SIZE) {
                    return guilds;
                }
                after = page.get(page.size() - 1).path("id").asText();
            }
        } catch (IOException e) {
            throw new IdentityBrokerException("Could not obtain guild list from Discord.", e);
        }
    }

    /**
     * Sends the request and returns the JSON response. If Discord returns HTTP 429 with a Retry-After
     * of at most {@link #MAX_RETRY_AFTER_SECONDS}, waits that time and sends the request one more time.
     *
     * @throws IdentityBrokerException if Discord rate limits the request
     */
    static JsonNode getJson(SimpleHttp request) throws IOException {
        for (int attempt = 1; ; attempt++) {
            double seconds;
            try (SimpleHttp.Response response = request.asResponse()) {
                if (response.getStatus() != 429) {
                    return response.asJson();
                }
                String retryAfter = response.getFirstHeader("Retry-After");
                seconds = parseSeconds(retryAfter);
                if (attempt > 1 || seconds > MAX_RETRY_AFTER_SECONDS) {
                    throw new IdentityBrokerException(String.format(
                            "Discord rate limit on %s (scope: %s, retry after: %s s)",
                            request.getUrl(), response.getFirstHeader("X-RateLimit-Scope"), retryAfter));
                }
                log.warnf("Discord rate limit on %s, retry after %s s", request.getUrl(), retryAfter);
            }
            sleep(seconds);
        }
    }

    private static double parseSeconds(String value) {
        try {
            return value == null ? Double.POSITIVE_INFINITY : Double.parseDouble(value);
        } catch (NumberFormatException e) {
            return Double.POSITIVE_INFINITY;
        }
    }

    private static void sleep(double seconds) {
        try {
            Thread.sleep((long) Math.ceil(seconds * 1000));
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IdentityBrokerException("Interrupted while waiting for the Discord rate limit", e);
        }
    }

    protected String getDefaultScopes() {
        String scopes = DEFAULT_SCOPE;

        if (getConfig().hasAllowedGuilds() || getConfig().hasBotToken()) {
            scopes += " " + GUILDS_SCOPE;
        }

        if (getConfig().hasDiscordRoleMapping()) {
            scopes += " " + ROLES_SCOPE;
        }

        log.info("Using scopes: " + scopes);
        return scopes;
    }
}
