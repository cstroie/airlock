<?php

declare(strict_types=1);

namespace App\Tests\Functional;

use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;

final class HealthTest extends WebTestCase
{
    public function testHealthEndpoint(): void
    {
        $client = static::createClient();
        $client->request('GET', '/healthz');

        self::assertResponseIsSuccessful();
        self::assertSame('{"status":"ok"}', $client->getResponse()->getContent());
    }

    public function testHomeFallsBackToRomanian(): void
    {
        $client = static::createClient();
        $client->request('GET', '/', server: ['HTTP_ACCEPT_LANGUAGE' => 'de-DE,de;q=0.9']);

        self::assertResponseIsSuccessful();
        self::assertSelectorTextContains('.brand__word', 'airlock');
        self::assertSelectorExists('html[lang="ro"]');
        self::assertSelectorTextContains('h1', 'copilului');
    }

    public function testLanguageSwitch(): void
    {
        $client = static::createClient();
        $client->request('GET', '/?lang=hu');

        self::assertResponseIsSuccessful();
        self::assertSelectorExists('html[lang="hu"]');
        self::assertSelectorTextContains('h1', 'lelettel');
    }

    public function testAcceptLanguageIsHonoured(): void
    {
        $client = static::createClient();
        $client->request('GET', '/', server: ['HTTP_ACCEPT_LANGUAGE' => 'en-GB,en;q=0.9']);

        self::assertSelectorExists('html[lang="en"]');
    }

    public function testNoInlineScriptsOrStyles(): void
    {
        $client = static::createClient();
        $client->request('GET', '/');
        $html = (string) $client->getResponse()->getContent();

        self::assertDoesNotMatchRegularExpression('/<script(?![^>]*\bsrc=)[^>]*>/i', $html, 'Inline <script> breaks the CSP.');
        self::assertDoesNotMatchRegularExpression('/\sstyle="/i', $html, 'Inline style attributes break the CSP.');
    }

    public function testUnknownPathIsNotFound(): void
    {
        $client = static::createClient();
        $client->request('GET', '/anything');

        self::assertResponseStatusCodeSame(404);
    }
}
