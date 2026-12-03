<?php

declare(strict_types=1);

namespace App\Design;

/** Fictional people and studies for the prototypes. No real data. */
final class DemoData
{
    /** @return array<string, mixed> */
    public static function all(): array
    {
        return [
            'who' => 'Andreea Marinescu',
            'children' => [
                ['id' => 'c1', 'name' => 'Matei Marinescu', 'born' => '2016-04-11', 'age' => '10 ani'],
                ['id' => 'c2', 'name' => 'Ilinca Marinescu', 'born' => '2020-09-02', 'age' => '6 ani'],
            ],
            'studies' => [
                ['date' => '2026-11-27', 'mod' => 'MR', 'desc' => 'RM genunchi drept, nativ', 'series' => 6, 'images' => 212, 'state' => 'ok', 'label' => 'Disponibilă, cu rezultat', 'checked' => true],
                ['date' => '2026-11-27', 'mod' => 'DX', 'desc' => 'Radiografie genunchi drept, 2 incidențe', 'series' => 2, 'images' => 2, 'state' => 'ok', 'label' => 'Disponibilă, rezultat ortopedie', 'checked' => true],
                ['date' => '2026-12-02', 'mod' => 'US', 'desc' => 'Ecografie articulară genunchi drept', 'series' => 1, 'images' => 14, 'state' => 'wait', 'label' => 'Se așteaptă rezultatul', 'checked' => false, 'disabled' => true],
                ['date' => '2025-03-14', 'mod' => 'CT', 'desc' => 'CT craniu, nativ', 'series' => 3, 'images' => 318, 'state' => 'ok', 'label' => 'Disponibilă, cu rezultat', 'checked' => false],
                ['date' => '2024-07-30', 'mod' => 'DX', 'desc' => 'Radiografie torace, incidență PA', 'series' => 1, 'images' => 1, 'state' => 'held', 'label' => 'Indisponibilă momentan', 'checked' => false, 'disabled' => true],
            ],
            'request' => [
                'number' => 'C-2026-04817',
                'received' => '3 dec. 2026, 10:42',
                'due' => '3 ian. 2027',
                'studies' => 2,
                'size' => '≈ 340 MB',
                'variant' => 'Original (DICOM, fără compresie suplimentară)',
            ],
            // Preview prototype: a synthetic head phantom stands in for a CT head.
            'preview' => [
                'patient' => 'Matei Marinescu',
                'date' => '2025-03-14',
                'study' => 'CT craniu, nativ',
                'series' => [
                    ['label' => 'Ax 5 mm', 'frames' => 32, 'plane' => 'ax', 'window' => 'soft'],
                    ['label' => 'Ax 1 mm os', 'frames' => 120, 'plane' => 'ax', 'window' => 'bone'],
                    ['label' => 'Cor MPR', 'frames' => 64, 'plane' => 'cor', 'window' => 'soft'],
                    ['label' => 'Sag MPR', 'frames' => 64, 'plane' => 'sag', 'window' => 'soft'],
                ],
            ],
        ];
    }
}
