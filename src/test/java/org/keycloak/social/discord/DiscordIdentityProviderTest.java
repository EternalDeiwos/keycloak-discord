package org.keycloak.social.discord;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.keycloak.broker.provider.BrokeredIdentityContext;
import org.keycloak.broker.provider.IdentityBrokerException;
import org.keycloak.broker.provider.util.SimpleHttp;
import org.keycloak.models.KeycloakSession;
import org.mockito.Mock;
import org.mockito.MockedStatic;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;

import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class DiscordIdentityProviderTest {

    DiscordIdentityProvider provider;
    ObjectMapper mapper;

    @Mock KeycloakSession session;
    @Mock DiscordIdentityProviderConfig config;

    @BeforeEach
    void setUp() {
        when(config.getAlias()).thenReturn("discord");
        when(config.isEnabled()).thenReturn(true);
        provider = new DiscordIdentityProvider(session, config);
        mapper = new ObjectMapper();
    }

    @Test
    void testNameDiscriminatorHandling() throws Exception {
        String json = """
{
  "id": "80351110224678912",
  "username": "Nelly",
  "discriminator": "1337",
  "email": "nelly@discord.com",
  "verified": true
}
        """;
        BrokeredIdentityContext user = provider.extractIdentityFromProfile(null, mapper.readTree(json));
        assertEquals("80351110224678912", user.getId());
        assertEquals("nelly#1337", user.getUsername());
    }

    @Test
    void testNameDiscriminatorHandling_NoDiscriminator() throws Exception {
        String json = """
{
  "id": "80351110224678912",
  "username": "nelly",
  "discriminator": "0",
  "email": "nelly@discord.com",
  "verified": true
}
        """;
        BrokeredIdentityContext user = provider.extractIdentityFromProfile(null, mapper.readTree(json));
        assertEquals("80351110224678912", user.getId());
        assertEquals("nelly", user.getUsername());
        assertEquals("nelly@discord.com", user.getEmail());
    }

    @Test
    void testExtractIdentity_NoAvatar() throws Exception {
        String json = """
{
  "id": "80351110224678912",
  "username": "nelly",
  "discriminator": "0",
  "email": "nelly@discord.com",
  "verified": true
}
        """;
        BrokeredIdentityContext user = provider.extractIdentityFromProfile(null, mapper.readTree(json));
        assertNull(user.getUserAttribute("picture"));
    }

    @Test
    void testExtractIdentity_WithStaticAvatar() throws Exception {
        String json = """
{
  "id": "80351110224678912",
  "username": "nelly",
  "discriminator": "0",
  "avatar": "8342729096ea3675442027381ff50dfe",
  "email": "nelly@discord.com",
  "verified": true
}
        """;
        BrokeredIdentityContext user = provider.extractIdentityFromProfile(null, mapper.readTree(json));
        assertEquals(
            "https://cdn.discordapp.com/avatars/80351110224678912/8342729096ea3675442027381ff50dfe.png?size=256",
            user.getUserAttribute("picture")
        );
    }

    @Test
    void testExtractIdentity_WithAnimatedAvatar() throws Exception {
        String json = """
{
  "id": "80351110224678912",
  "username": "nelly",
  "discriminator": "0",
  "avatar": "a_8342729096ea3675442027381ff50dfe",
  "email": "nelly@discord.com",
  "verified": true
}
        """;
        BrokeredIdentityContext user = provider.extractIdentityFromProfile(null, mapper.readTree(json));
        assertEquals(
            "https://cdn.discordapp.com/avatars/80351110224678912/a_8342729096ea3675442027381ff50dfe.gif?size=256",
            user.getUserAttribute("picture")
        );
    }

    @Test
    void testExtractIdentity_EmailNotVerified_ShouldThrow() throws Exception {
        String json = """
{
  "id": "80351110224678912",
  "username": "nelly",
  "discriminator": "0",
  "email": "nelly@discord.com",
  "verified": false
}
        """;
        JsonNode profile = mapper.readTree(json);
        assertThrows(IdentityBrokerException.class,
                () -> provider.extractIdentityFromProfile(null, profile),
                "Should reject unverified email");
    }

    @Test
    void testExtractIdentity_EmailWithMissingVerifiedField_ShouldThrow() throws Exception {
        String json = """
{
  "id": "80351110224678912",
  "username": "nelly",
  "discriminator": "0",
  "email": "nelly@discord.com"
}
        """;
        JsonNode profile = mapper.readTree(json);
        assertThrows(IdentityBrokerException.class,
                () -> provider.extractIdentityFromProfile(null, profile),
                "Should reject when verified field is absent");
    }

    @Test
    void testExtractIdentity_NoEmail_ShouldSucceed() throws Exception {
        String json = """
{
  "id": "80351110224678912",
  "username": "nelly",
  "discriminator": "0"
}
        """;
        BrokeredIdentityContext user = provider.extractIdentityFromProfile(null, mapper.readTree(json));
        assertEquals("nelly", user.getUsername());
        assertNull(user.getEmail());
    }

    @Test
    void testDefaultScopes_WithBotToken_ShouldRequestGuilds() {
        assertFalse(provider.getDefaultScopes().contains(DiscordIdentityProvider.GUILDS_SCOPE));

        when(config.hasBotToken()).thenReturn(true);
        assertTrue(provider.getDefaultScopes().contains(DiscordIdentityProvider.GUILDS_SCOPE));
    }

    @Test
    void testFetchGuilds_ShouldFollowPagination() throws Exception {
        ArrayNode fullPage = mapper.createArrayNode();
        for (int i = 1; i <= 200; i++) {
            fullPage.addObject().put("id", String.valueOf(i));
        }
        ArrayNode lastPage = mapper.createArrayNode();
        lastPage.addObject().put("id", "201");

        SimpleHttp http = mock(SimpleHttp.class);
        when(http.header(anyString(), anyString())).thenReturn(http);
        when(http.param(anyString(), anyString())).thenReturn(http);
        SimpleHttp.Response fullResponse = response(200, fullPage, null);
        SimpleHttp.Response lastResponse = response(200, lastPage, null);
        when(http.asResponse()).thenReturn(fullResponse, lastResponse);

        try (MockedStatic<SimpleHttp> simpleHttp = mockStatic(SimpleHttp.class)) {
            simpleHttp.when(() -> SimpleHttp.doGet(DiscordIdentityProvider.GROUP_URL, session)).thenReturn(http);

            List<JsonNode> guilds = DiscordIdentityProvider.fetchGuilds(session, "Bot token");

            assertEquals(201, guilds.size());
            verify(http, times(2)).header("Authorization", "Bot token");
            verify(http).param("after", "0");
            verify(http).param("after", "200");
        }
    }

    @Test
    void testGetJson_RateLimitedOneTime_ShouldRetry() throws Exception {
        JsonNode body = mapper.readTree("[]");
        SimpleHttp http = mock(SimpleHttp.class);
        SimpleHttp.Response limited = response(429, mapper.readTree("{}"), "0");
        SimpleHttp.Response ok = response(200, body, null);
        when(http.asResponse()).thenReturn(limited, ok);

        assertSame(body, DiscordIdentityProvider.getJson(http));
        verify(http, times(2)).asResponse();
    }

    @Test
    void testGetJson_RateLimitedTwoTimes_ShouldThrow() throws Exception {
        SimpleHttp http = mock(SimpleHttp.class);
        SimpleHttp.Response first = response(429, mapper.readTree("{}"), "0");
        SimpleHttp.Response second = response(429, mapper.readTree("{}"), "0");
        when(http.asResponse()).thenReturn(first, second);

        assertThrows(IdentityBrokerException.class, () -> DiscordIdentityProvider.getJson(http));
    }

    @Test
    void testGetJson_LongRetryAfter_ShouldThrowWithoutRetry() throws Exception {
        SimpleHttp http = mock(SimpleHttp.class);
        SimpleHttp.Response limited = response(429, mapper.readTree("{}"), "30");
        when(http.asResponse()).thenReturn(limited);

        assertThrows(IdentityBrokerException.class, () -> DiscordIdentityProvider.getJson(http));
        verify(http).asResponse();
    }

    @Test
    void testFederatedIdentity_WithBotToken_ShouldFetchUserGuildsOneTimeAndStoreThem() throws Exception {
        String joined = "111111111111111111";
        String notJoined = "222222222222222222";
        when(config.hasAllowedGuilds()).thenReturn(true);
        when(config.getAllowedGuildsAsSet()).thenReturn(Set.of(joined));
        when(config.hasBotToken()).thenReturn(true);
        when(config.hasDiscordRoleMapping()).thenReturn(true);
        when(config.getDiscordRoleMappingAsMap()).thenReturn(Map.of(
                joined, Map.of("1", "group"), notJoined, Map.of("2", "other")));

        SimpleHttp profileHttp = http(mapper.readTree("{\"id\":\"42\",\"username\":\"user\",\"discriminator\":\"0\"}"));
        SimpleHttp guildsHttp = http(mapper.readTree("[{\"id\":\"" + joined + "\",\"name\":\"Guild\",\"icon\":null,\"features\":[\"X\"]}]"));
        SimpleHttp memberHttp = http(mapper.readTree("{\"joined_at\":\"2020-01-01\",\"roles\":[\"1\"]}"));

        try (MockedStatic<SimpleHttp> simpleHttp = mockStatic(SimpleHttp.class)) {
            simpleHttp.when(() -> SimpleHttp.doGet(DiscordIdentityProvider.PROFILE_URL, session)).thenReturn(profileHttp);
            simpleHttp.when(() -> SimpleHttp.doGet(DiscordIdentityProvider.GROUP_URL, session)).thenReturn(guildsHttp);
            simpleHttp.when(() -> SimpleHttp.doGet(String.format(DiscordIdentityProvider.GUILD_MEMBER_URL, joined), session)).thenReturn(memberHttp);

            BrokeredIdentityContext user = provider.doGetFederatedIdentity("token");

            simpleHttp.verify(() -> SimpleHttp.doGet(DiscordIdentityProvider.GROUP_URL, session));
            simpleHttp.verify(() -> SimpleHttp.doGet(String.format(DiscordIdentityProvider.GUILD_MEMBER_URL, notJoined), session), never());
            assertEquals("[{\"id\":\"" + joined + "\",\"name\":\"Guild\",\"icon\":null}]",
                    user.getContextData().get(DiscordIdentityProvider.USER_GUILDS));
        }
    }

    private SimpleHttp http(JsonNode body) throws Exception {
        SimpleHttp http = mock(SimpleHttp.class);
        when(http.header(anyString(), anyString())).thenReturn(http);
        when(http.param(anyString(), anyString())).thenReturn(http);
        when(http.asJson()).thenReturn(body);
        SimpleHttp.Response response = response(200, body, null);
        when(http.asResponse()).thenReturn(response);
        return http;
    }

    private static SimpleHttp.Response response(int status, JsonNode body, String retryAfter) throws Exception {
        SimpleHttp.Response response = mock(SimpleHttp.Response.class);
        when(response.getStatus()).thenReturn(status);
        when(response.asJson()).thenReturn(body);
        when(response.getFirstHeader("Retry-After")).thenReturn(retryAfter);
        return response;
    }
}
