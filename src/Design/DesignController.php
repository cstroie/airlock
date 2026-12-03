<?php

declare(strict_types=1);

namespace App\Design;

use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Exception\NotFoundHttpException;
use Symfony\Component\Routing\Attribute\Route;

/**
 * Page prototypes with fictional demo data. Routed in the dev environment
 * only (config/roles/portal/routes.yaml). Texts are literal Romanian; real
 * pages move them to translation files as features are built.
 */
final class DesignController extends AbstractController
{
    private const PAGES = [
        'ticket' => 'Ticket redemption — SMS step',
        'catalog' => 'Studies of a child (parent view)',
        'request' => 'Request status (airlock track)',
        'preview' => 'Mobile preview (lightbox)',
        'upload' => 'Send studies done elsewhere',
        'desk-ticket' => 'Front desk — issue a ticket',
    ];

    #[Route('/_design', name: 'design_index', methods: ['GET'])]
    public function index(): Response
    {
        return $this->render('design/index.html.twig', ['pages' => self::PAGES]);
    }

    #[Route('/_design/{page}', name: 'design_page', methods: ['GET'], requirements: ['page' => '[a-z-]+'])]
    public function page(string $page): Response
    {
        if (!isset(self::PAGES[$page])) {
            throw new NotFoundHttpException();
        }

        return $this->render('design/'.$page.'.html.twig', DemoData::all());
    }
}
