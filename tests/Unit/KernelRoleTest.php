<?php

declare(strict_types=1);

namespace App\Tests\Unit;

use App\Kernel;
use PHPUnit\Framework\TestCase;

final class KernelRoleTest extends TestCase
{
    public function testRolesHaveSeparateCacheDirectories(): void
    {
        $portal = new Kernel('test', false, 'portal');
        $bridge = new Kernel('test', false, 'bridge');

        self::assertNotSame($portal->getCacheDir(), $bridge->getCacheDir());
        self::assertSame('bridge', $bridge->getRole());
    }

    public function testUnknownRoleIsRejected(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        new Kernel('test', false, 'public');
    }
}
