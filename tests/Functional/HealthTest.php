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

    public function testHomeIsRomanianByDefault(): void
    {
        $client = static::createClient();
        $client->request('GET', '/');

        self::assertResponseIsSuccessful();
        self::assertSelectorTextContains('h1', 'Airlock');
        self::assertSelectorExists('html[lang="ro"]');
    }

    public function testUnknownPathIsNotFound(): void
    {
        $client = static::createClient();
        $client->request('GET', '/anything');

        self::assertResponseStatusCodeSame(404);
    }
}
