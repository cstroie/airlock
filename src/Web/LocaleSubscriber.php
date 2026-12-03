<?php

declare(strict_types=1);

namespace App\Web;

use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\EventDispatcher\Attribute\AsEventListener;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\KernelEvents;

/**
 * Locale from ?lang= (remembered in the session), else the browser's
 * Accept-Language among the enabled locales, else Romanian.
 */
final class LocaleSubscriber
{
    /** @param list<string> $enabledLocales */
    public function __construct(
        #[Autowire('%kernel.enabled_locales%')] private readonly array $enabledLocales,
        #[Autowire('%kernel.default_locale%')] private readonly string $defaultLocale,
    ) {
    }

    #[AsEventListener(event: KernelEvents::REQUEST, priority: 20)]
    public function onRequest(RequestEvent $event): void
    {
        if (!$event->isMainRequest()) {
            return;
        }
        $request = $event->getRequest();

        $asked = $request->query->getString('lang');
        if (\in_array($asked, $this->enabledLocales, true)) {
            $request->setLocale($asked);
            if ($request->hasSession()) {
                $request->getSession()->set('_locale', $asked);
            }

            return;
        }

        if ($request->hasPreviousSession()) {
            $stored = $request->getSession()->get('_locale');
            if (\is_string($stored) && \in_array($stored, $this->enabledLocales, true)) {
                $request->setLocale($stored);

                return;
            }
        }

        $request->setLocale($request->getPreferredLanguage($this->enabledLocales) ?? $this->defaultLocale);
    }
}
