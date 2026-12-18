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
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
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
        mockedCsrfGuard = mockStatic(CsrfGuard.class);
        mockedCsrfGuard.when(CsrfGuard::getInstance).thenReturn(csrfGuard);
        when(csrfGuard.isEnabled()).thenReturn(true);
        when(csrfGuard.isProtectEnabled()).thenReturn(true);
        when(csrfGuard.isAjaxEnabled()).thenReturn(true);
        when(csrfGuard.getTokenName()).thenReturn("CSRF-TOKEN");
        when(csrfGuard.getLogicalSessionExtractor()).thenReturn(extractor);
        when(csrfGuard.getTokenHolder()).thenReturn(tokenHolder);
        when(csrfGuard.getTokenService()).thenReturn(new TokenService(csrfGuard));
        when(csrfGuard.getPrng()).thenReturn(new SecureRandom());
        when(csrfGuard.getTokenLength()).thenReturn(32);
        doCallRealMethod().when(csrfGuard).onSessionDestroyed(any(LogicalSession.class));
        when(extractor.extract(request)).thenAnswer(invocation -> currentSession.get());
        when(request.getRequestURI()).thenReturn("/session.jsp");
        when(request.getMethod()).thenReturn("GET");
        when(request.getHeaders("X-Requested-With"))
                .thenAnswer(invocation -> Collections.enumeration(Collections.singleton("XMLHttpRequest")));
        currentSession.set(newSession());
    }

    @AfterEach
    void tearDown() {
        sessionKeys.forEach(tokenHolder::remove);
        mockedCsrfGuard.close();
    }

    @Test
    void doesNotRecreateTokensAfterSessionInvalidation() throws Exception {
        final String sessionKey = currentSession.get().getKey();
        tokenHolder.setMasterToken(sessionKey, "old-token");

        filter.doFilter(request, response, (req, res) -> invalidateCurrentSession());

        assertNull(tokenHolder.getToken(sessionKey));
        verify(response, never()).setHeader(eq("CSRF-TOKEN"), anyString());
        verify(extractor, never()).extractOrCreate(any());
    }

    @Test
    void repeatedSessionInvalidationDoesNotRetainTokens() throws Exception {
        for (int i = 0; i < 100; i++) {
            currentSession.set(newSession());
            final String sessionKey = currentSession.get().getKey();
            tokenHolder.setMasterToken(sessionKey, "old-token");

            filter.doFilter(request, response, (req, res) -> invalidateCurrentSession());

            assertNull(tokenHolder.getToken(sessionKey));
        }
    }

    @Test
    void usesReplacementSessionAfterInvalidation() throws Exception {
        final String oldKey = currentSession.get().getKey();
        tokenHolder.setMasterToken(oldKey, "old-token");
        final LogicalSession replacement = newSession();

        filter.doFilter(request, response, (req, res) -> {
            invalidateCurrentSession();
            currentSession.set(replacement);
        });

        assertNull(tokenHolder.getToken(oldKey));
        assertNotNull(tokenHolder.getToken(replacement.getKey()));
        final String replacementToken = tokenHolder.getToken(replacement.getKey()).getMasterToken();
        verify(response).setHeader(eq("CSRF-TOKEN"), contains(replacementToken));
    }

    @Test
    void usesCurrentKeyAfterSessionIdChanges() throws Exception {
        final LogicalSession session = currentSession.get();
        final String oldKey = session.getKey();
        final String newKey = UUID.randomUUID().toString();
        sessionKeys.add(newKey);
        tokenHolder.setMasterToken(oldKey, "old-token");

        filter.doFilter(request, response, (req, res) -> {
            tokenHolder.remove(oldKey);
            when(session.getKey()).thenReturn(newKey);
        });

        assertNull(tokenHolder.getToken(oldKey));
        assertNotNull(tokenHolder.getToken(newKey));
    }

    @Test
    void createsTokensForAnActiveSessionOnAnUnprotectedPage() throws Exception {
        final FilterChain chain = mock(FilterChain.class);

        filter.doFilter(request, response, chain);

        assertNotNull(tokenHolder.getToken(currentSession.get().getKey()));
        verify(chain).doFilter(eq(request), any(HttpServletResponse.class));
        verify(response).setHeader(eq("CSRF-TOKEN"), anyString());
    }

    @Test
    void preservesAnExistingMasterToken() throws Exception {
        final String sessionKey = currentSession.get().getKey();
        tokenHolder.setMasterToken(sessionKey, "existing-token");

        filter.doFilter(request, response, mock(FilterChain.class));

        assertEquals("existing-token", tokenHolder.getToken(sessionKey).getMasterToken());
    }

    @Test
    void acceptsAValidTokenOnAProtectedPage() throws Exception {
        protectCurrentPage();
        tokenHolder.setMasterToken(currentSession.get().getKey(), "valid-token");
        when(request.getHeader("CSRF-TOKEN")).thenReturn("valid-token");
        final FilterChain chain = mock(FilterChain.class);

        filter.doFilter(request, response, chain);

        verify(chain).doFilter(eq(request), any(HttpServletResponse.class));
    }

    @Test
    void rejectsAnInvalidTokenOnAProtectedPage() throws Exception {
        protectCurrentPage();
        tokenHolder.setMasterToken(currentSession.get().getKey(), "valid-token");
        when(request.getHeader("CSRF-TOKEN")).thenReturn("invalid-token");
        final FilterChain chain = mock(FilterChain.class);

        filter.doFilter(request, response, chain);

        verifyNoInteractions(chain);
    }

    @Test
    void rejectsAMissingTokenOnAProtectedPage() throws Exception {
        protectCurrentPage();
        tokenHolder.setMasterToken(currentSession.get().getKey(), "valid-token");
        final FilterChain chain = mock(FilterChain.class);

        filter.doFilter(request, response, chain);

        verifyNoInteractions(chain);
    }

    @Test
    void leavesRequestsWithoutASessionUnchanged() throws Exception {
        currentSession.set(null);
        final FilterChain chain = mock(FilterChain.class);

        filter.doFilter(request, response, chain);

        verify(chain).doFilter(request, response);
        verify(extractor, never()).extractOrCreate(any());
        verify(response, never()).setHeader(eq("CSRF-TOKEN"), anyString());
    }

    @Test
    void doesNotRecreateTokensAfterAnInvalidationAction() throws Exception {
        protectCurrentPage();
        final String sessionKey = currentSession.get().getKey();
        tokenHolder.setMasterToken(sessionKey, "valid-token");
        when(csrfGuard.getActions()).thenReturn(Collections.singletonList(new Invalidate()));
        final FilterChain chain = mock(FilterChain.class);

        filter.doFilter(request, response, chain);

        assertNull(tokenHolder.getToken(sessionKey));
        verifyNoInteractions(chain);
        verify(response, never()).setHeader(eq("CSRF-TOKEN"), anyString());
    }

    @Test
    void preservesPageTokensForAnActiveSession() throws Exception {
        protectCurrentPage();
        when(csrfGuard.isTokenPerPageEnabled()).thenReturn(true);
        final String sessionKey = currentSession.get().getKey();
        tokenHolder.setMasterToken(sessionKey, "master-token");
        tokenHolder.setPageToken(sessionKey, "/session.jsp", "page-token");
        when(request.getHeader("CSRF-TOKEN")).thenReturn("page-token");
        final FilterChain chain = mock(FilterChain.class);

        filter.doFilter(request, response, chain);

        assertEquals("page-token", tokenHolder.getPageToken(sessionKey, "/session.jsp"));
        verify(chain).doFilter(eq(request), any(HttpServletResponse.class));
    }

    @Test
    void doesNotRecreateTokensWhenAnotherRequestInvalidatesTheSession() throws Exception {
        final String sessionKey = currentSession.get().getKey();
        tokenHolder.setMasterToken(sessionKey, "old-token");
        final ExecutorService executor = Executors.newSingleThreadExecutor();
        try {
            filter.doFilter(request, response, (req, res) -> {
                try {
                    executor.submit(this::invalidateCurrentSession).get(5, TimeUnit.SECONDS);
                } catch (final Exception e) {
                    throw new AssertionError(e);
                }
            });

            assertNull(tokenHolder.getToken(sessionKey));
        } finally {
            executor.shutdownNow();
        }
    }

    private LogicalSession newSession() {
        final LogicalSession session = mock(LogicalSession.class);
        final String sessionKey = UUID.randomUUID().toString();
        sessionKeys.add(sessionKey);
        when(session.getKey()).thenReturn(sessionKey);
        doAnswer(invocation -> {
            csrfGuard.onSessionDestroyed(session);
            currentSession.compareAndSet(session, null);
            return null;
        }).when(session).invalidate();
        return session;
    }

    private void invalidateCurrentSession() {
        currentSession.get().invalidate();
    }

    private void protectCurrentPage() {
        when(csrfGuard.getProtectedPages()).thenReturn(Collections.singleton("/session.jsp"));
    }
}
