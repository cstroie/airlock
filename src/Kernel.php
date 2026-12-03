<?php

declare(strict_types=1);

namespace App;

use Symfony\Bundle\FrameworkBundle\Kernel\MicroKernelTrait;
use Symfony\Component\DependencyInjection\Loader\Configurator\ContainerConfigurator;
use Symfony\Component\HttpKernel\Kernel as BaseKernel;
use Symfony\Component\Routing\Loader\Configurator\RoutingConfigurator;

/**
 * One code base, two deployment roles (see docs/adr/0002):
 *  - portal: DMZ web application (public, staff and bridge virtual hosts)
 *  - bridge: internal worker; no HTTP entry point
 *
 * The role comes from APP_ROLE and selects config/roles/<role>/.
 */
final class Kernel extends BaseKernel
{
    use MicroKernelTrait {
        configureContainer as private configureCommonContainer;
        configureRoutes as private configureCommonRoutes;
    }

    public const ROLES = ['portal', 'bridge'];

    private readonly string $role;

    public function __construct(string $environment, bool $debug, ?string $role = null)
    {
        $role ??= $_SERVER['APP_ROLE'] ?? $_ENV['APP_ROLE'] ?? 'portal';
        if (!\in_array($role, self::ROLES, true)) {
            throw new \InvalidArgumentException(\sprintf('Invalid APP_ROLE "%s".', $role));
        }
        $this->role = $role;
        parent::__construct($environment, $debug);
    }

    public function getRole(): string
    {
        return $this->role;
    }

    public function getCacheDir(): string
    {
        return $this->getProjectDir().'/var/cache/'.$this->role.'/'.$this->environment;
    }

    public function getLogDir(): string
    {
        return $this->getProjectDir().'/var/log/'.$this->role;
    }

    protected function getKernelParameters(): array
    {
        return parent::getKernelParameters() + ['airlock.role' => $this->role];
    }

    private function configureContainer(ContainerConfigurator $container, \Symfony\Component\Config\Loader\LoaderInterface $loader, \Symfony\Component\DependencyInjection\ContainerBuilder $builder): void
    {
        $this->configureCommonContainer($container, $loader, $builder);

        $container->import($this->getConfigDir().'/roles/'.$this->role.'/services.yaml');
    }

    private function configureRoutes(RoutingConfigurator $routes): void
    {
        $this->configureCommonRoutes($routes);

        $file = $this->getConfigDir().'/roles/'.$this->role.'/routes.yaml';
        if (is_file($file)) {
            $routes->import($file);
        }
    }
}
