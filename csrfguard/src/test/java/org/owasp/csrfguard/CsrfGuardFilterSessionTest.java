/*
 * The OWASP CSRFGuard Project, BSD License
 * Copyright (c) 2011, Eric Sheridan (eric@infraredsecurity.com)
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 *     1. Redistributions of source code must retain the above copyright notice,
 *        this list of conditions and the following disclaimer.
 *     2. Redistributions in binary form must reproduce the above copyright
 *        notice, this list of conditions and the following disclaimer in the
 *        documentation and/or other materials provided with the distribution.
 *     3. Neither the name of OWASP nor the names of its contributors may be used
 *        to endorse or promote products derived from this software without specific
 *        prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
 * AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
 * (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
 * LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON
 * ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
 * SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

package org.owasp.csrfguard;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.MockedStatic;
import org.owasp.csrfguard.action.Invalidate;
import org.owasp.csrfguard.session.LogicalSession;
import org.owasp.csrfguard.token.service.TokenService;
import org.owasp.csrfguard.token.storage.LogicalSessionExtractor;
import org.owasp.csrfguard.token.storage.impl.InMemoryTokenHolder;

import javax.servlet.FilterChain;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.security.SecureRandom;
import java.util.Collections;
import java.util.HashSet;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

class CsrfGuardFilterSessionTest {

    private final CsrfGuard csrfGuard = mock(CsrfGuard.class);
    private final HttpServletRequest request = mock(HttpServletRequest.class);
    private final HttpServletResponse response = mock(HttpServletResponse.class);
    private final LogicalSessionExtractor extractor = mock(LogicalSessionExtractor.class);
    private final InMemoryTokenHolder tokenHolder = new InMemoryTokenHolder();
    private final AtomicReference<LogicalSession> currentSession = new AtomicReference<>();
    private final Set<String> sessionKeys = new HashSet<>();
    private final CsrfGuardFilter filter = new CsrfGuardFilter();
    private MockedStatic<CsrfGuard> mockedCsrfGuard;

    @BeforeEach
    void setUp() {
        this.mockedCsrfGuard = mockStatic(CsrfGuard.class);
        this.mockedCsrfGuard.when(CsrfGuard::getInstance).thenReturn(this.csrfGuard);
        when(this.csrfGuard.isEnabled()).thenReturn(true);
        when(this.csrfGuard.isProtectEnabled()).thenReturn(true);
        when(this.csrfGuard.isAjaxEnabled()).thenReturn(true);
        when(this.csrfGuard.isRotateEnabled()).thenReturn(true);
        when(this.csrfGuard.isRotateEnabled(this.request)).thenCallRealMethod();
        when(this.csrfGuard.getTokenName()).thenReturn("CSRF-TOKEN");
        when(this.csrfGuard.getLogicalSessionExtractor()).thenReturn(this.extractor);
        when(this.csrfGuard.getTokenHolder()).thenReturn(this.tokenHolder);
        when(this.csrfGuard.getTokenService()).thenReturn(new TokenService(this.csrfGuard));
        when(this.csrfGuard.getPrng()).thenReturn(new SecureRandom());
        when(this.csrfGuard.getTokenLength()).thenReturn(32);
        doCallRealMethod().when(this.csrfGuard).onSessionDestroyed(any(LogicalSession.class));
        when(this.extractor.extract(this.request)).thenAnswer(invocation -> this.currentSession.get());
        when(this.request.getRequestURI()).thenReturn("/session.jsp");
        when(this.request.getMethod()).thenReturn("GET");
        when(this.request.getHeaders("X-Requested-With"))
                .thenAnswer(invocation -> Collections.enumeration(Collections.singleton("XMLHttpRequest")));
        this.currentSession.set(newSession());
    }

    @AfterEach
    void tearDown() {
        this.sessionKeys.forEach(this.tokenHolder::remove);
        this.mockedCsrfGuard.close();
    }

    @Test
    void doesNotRecreateTokensAfterSessionInvalidation() throws Exception {
        final String sessionKey = this.currentSession.get().getKey();
        this.tokenHolder.setMasterToken(sessionKey, "old-token");

        this.filter.doFilter(this.request, this.response, (req, res) -> invalidateCurrentSession());

        assertNull(this.tokenHolder.getToken(sessionKey));
        verify(this.response, never()).setHeader(eq("CSRF-TOKEN"), anyString());
        verify(this.extractor, never()).extractOrCreate(any());
    }

    @Test
    void repeatedSessionInvalidationDoesNotRetainTokens() throws Exception {
        for (int i = 0; i < 100; i++) {
            this.currentSession.set(newSession());
            final String sessionKey = this.currentSession.get().getKey();
            this.tokenHolder.setMasterToken(sessionKey, "old-token");

            this.filter.doFilter(this.request, this.response, (req, res) -> invalidateCurrentSession());

            assertNull(this.tokenHolder.getToken(sessionKey));
        }
    }

    @Test
    void usesReplacementSessionAfterInvalidation() throws Exception {
        final String oldKey = this.currentSession.get().getKey();
        this.tokenHolder.setMasterToken(oldKey, "old-token");
        final LogicalSession replacement = newSession();

        this.filter.doFilter(this.request, this.response, (req, res) -> {
            invalidateCurrentSession();
            this.currentSession.set(replacement);
        });

        assertNull(this.tokenHolder.getToken(oldKey));
        assertNotNull(this.tokenHolder.getToken(replacement.getKey()));
        final String replacementToken = this.tokenHolder.getToken(replacement.getKey()).getMasterToken();
        verify(this.response).setHeader(eq("CSRF-TOKEN"), contains(replacementToken));
    }

    @Test
    void usesCurrentKeyAfterSessionIdChanges() throws Exception {
        final LogicalSession session = this.currentSession.get();
        final String oldKey = session.getKey();
        final String newKey = UUID.randomUUID().toString();
        this.sessionKeys.add(newKey);

        this.filter.doFilter(this.request, this.response, (req, res) -> when(session.getKey()).thenReturn(newKey));

        assertNull(this.tokenHolder.getToken(oldKey));
        final String token = this.tokenHolder.getToken(newKey).getMasterToken();
        verify(this.response).setHeader(eq("CSRF-TOKEN"), contains(token));
    }

    @Test
    void createsTokensForAnActiveSessionOnAnUnprotectedPage() throws Exception {
        final FilterChain chain = mock(FilterChain.class);

        this.filter.doFilter(this.request, this.response, chain);

        assertNotNull(this.tokenHolder.getToken(this.currentSession.get().getKey()));
        verify(chain).doFilter(eq(this.request), any(HttpServletResponse.class));
        verify(this.response).setHeader(eq("CSRF-TOKEN"), anyString());
    }

    @Test
    void preservesAnExistingMasterToken() throws Exception {
        final String sessionKey = this.currentSession.get().getKey();
        this.tokenHolder.setMasterToken(sessionKey, "existing-token");

        this.filter.doFilter(this.request, this.response, mock(FilterChain.class));

        assertEquals("existing-token", this.tokenHolder.getToken(sessionKey).getMasterToken());
    }

    @Test
    void doesNotRegenerateTokensAfterProtectedAjaxLogout() throws Exception {
        final String key = prepareProtectedRequest();
        when(this.request.getHeader("CSRF-TOKEN")).thenReturn("valid-token");

        this.filter.doFilter(this.request, this.response, (req, res) -> {
            assertEquals("valid-token", this.tokenHolder.getToken(key).getMasterToken());
            invalidateCurrentSession();
        });

        assertNull(this.tokenHolder.getToken(key));
        verify(this.response, never()).setHeader(eq("CSRF-TOKEN"), anyString());
    }

    @Test
    void preservesRotationForProtectedNonAjaxRequests() throws Exception {
        final String key = prepareProtectedRequest();
        when(this.request.getParameter("CSRF-TOKEN")).thenReturn("valid-token");
        when(this.request.getHeaders("X-Requested-With")).thenReturn(Collections.enumeration(Collections.emptyList()));

        final FilterChain chain = mock(FilterChain.class);

        this.filter.doFilter(this.request, this.response, chain);

        verify(chain).doFilter(eq(this.request), any(HttpServletResponse.class));
        assertNotEquals("valid-token", this.tokenHolder.getToken(key).getMasterToken());
        verify(this.response, never()).setHeader(eq("CSRF-TOKEN"), anyString());
    }

    @Test
    void rejectsAnInvalidTokenOnAProtectedPage() throws Exception {
        prepareProtectedRequest();
        when(this.request.getHeader("CSRF-TOKEN")).thenReturn("invalid-token");
        final FilterChain chain = mock(FilterChain.class);

        this.filter.doFilter(this.request, this.response, chain);

        verifyNoInteractions(chain);
    }

    @Test
    void rejectsAMissingTokenOnAProtectedPage() throws Exception {
        prepareProtectedRequest();
        final FilterChain chain = mock(FilterChain.class);

        this.filter.doFilter(this.request, this.response, chain);

        verifyNoInteractions(chain);
    }

    @Test
    void leavesRequestsWithoutASessionUnchanged() throws Exception {
        this.currentSession.set(null);
        final FilterChain chain = mock(FilterChain.class);

        this.filter.doFilter(this.request, this.response, chain);

        verify(chain).doFilter(this.request, this.response);
        verify(this.extractor, never()).extractOrCreate(any());
        verify(this.response, never()).setHeader(eq("CSRF-TOKEN"), anyString());
    }

    @Test
    void doesNotRecreateTokensAfterAnInvalidationAction() throws Exception {
        final String sessionKey = prepareProtectedRequest();
        when(this.csrfGuard.getActions()).thenReturn(Collections.singletonList(new Invalidate()));
        final FilterChain chain = mock(FilterChain.class);

        this.filter.doFilter(this.request, this.response, chain);

        assertNull(this.tokenHolder.getToken(sessionKey));
        verifyNoInteractions(chain);
        verify(this.response, never()).setHeader(eq("CSRF-TOKEN"), anyString());
    }

    @Test
    void preservesPageTokensForAnActiveSession() throws Exception {
        protectCurrentPage();
        when(this.csrfGuard.isTokenPerPageEnabled()).thenReturn(true);
        final String sessionKey = this.currentSession.get().getKey();
        this.tokenHolder.setMasterToken(sessionKey, "master-token");
        this.tokenHolder.setPageToken(sessionKey, "/session.jsp", "page-token");
        when(this.request.getHeader("CSRF-TOKEN")).thenReturn("page-token");
        final FilterChain chain = mock(FilterChain.class);

        this.filter.doFilter(this.request, this.response, chain);

        assertEquals("page-token", this.tokenHolder.getPageToken(sessionKey, "/session.jsp"));
        verify(chain).doFilter(eq(this.request), any(HttpServletResponse.class));
    }

    @Test
    void doesNotRetainTokensIfLogoutCompletesDuringSessionLookup() throws Exception {
        final LogicalSession session = this.currentSession.get();
        final String key = session.getKey();
        this.tokenHolder.setMasterToken(key, "old-token");

        this.filter.doFilter(this.request, this.response, (req, res) -> {
            doAnswer(invocation -> {
                session.invalidate();
                return session;
            }).when(this.extractor).extract(this.request);
        });

        assertNull(this.tokenHolder.getToken(key));
        verify(this.response, never()).setHeader(eq("CSRF-TOKEN"), anyString());
    }

    private LogicalSession newSession() {
        final LogicalSession session = mock(LogicalSession.class);
        final String sessionKey = UUID.randomUUID().toString();
        this.sessionKeys.add(sessionKey);
        when(session.getKey()).thenReturn(sessionKey);
        doAnswer(invocation -> {
            when(session.isInvalidated()).thenReturn(true);
            this.csrfGuard.onSessionDestroyed(session);
            this.currentSession.compareAndSet(session, null);
            return null;
        }).when(session).invalidate();
        return session;
    }

    private void invalidateCurrentSession() {
        this.currentSession.get().invalidate();
    }

    private String prepareProtectedRequest() {
        protectCurrentPage();
        final String key = this.currentSession.get().getKey();
        this.tokenHolder.setMasterToken(key, "valid-token");
        return key;
    }

    private void protectCurrentPage() {
        when(this.csrfGuard.getProtectedPages()).thenReturn(Collections.singleton("/session.jsp"));
    }
}
